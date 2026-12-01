/*
 * Copyright 2025 Dynatrace LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include "netstat.h"
#include "bpf_generic/src/bpf_wrapper.h"
#include "bpf_generic/src/log.h"
#include "configuration.h"
#include "proc_tcp.h"
#include "system_utils.h"
#include <iomanip>
#include <iostream>
#include <poll.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace netstat {

constexpr auto INACTIVE_TIMEOUT = minutes(1);
constexpr unsigned INTERVAL_DIVIDER = 10;

static int getWindowWidth() {
	winsize sz{};
	if (ioctl(0, TIOCGWINSZ, &sz) < 0) {
		LOG_DEBUG("cannot get window size");
	}
	return sz.ws_col;
}

template <typename IPTYPE, typename T, typename F>
void NetStat::process_bpf_map(int fd, F func) {
	IPTYPE previousKey{};
	IPTYPE currentKey{};
	for (int k = 0; k < max_map_size && mapsWrapper->getNextKey(fd, &previousKey, &currentKey); ++k) {
		T val{};
		if (mapsWrapper->lookupElement(fd, &currentKey, &val)) {
			if (currentKey.sport > 0) {
				std::unique_lock l(mx_aggr);
				auto& el = connections<IPTYPE>()[currentKey];
				if (func(el, val)) {
					el.update_time = getCurrentTimeFromSteadyClock();
				}
			} else {
				LOG_DEBUG("src port = 0 for {}", to_string(currentKey));
				mapsWrapper->removeElement(fd, static_cast<const void*>(&currentKey));
			}
		}
		previousKey = currentKey;
	}
}

template <typename IPTYPE>
void NetStat::update(const bpf::bpf_fds& fds) {
	process_bpf_map<IPTYPE, pid_comm_t>(fds.pid_fd, [&](auto& el, const auto& val) {
		uint32_t pid = static_cast<uint32_t>(val.pid >> 32);
		if (el.pid == 0) {
			el.pid = pid;
		}
		return false;
	});

	process_bpf_map<IPTYPE, stats_t>(fds.stats_fd, [&](auto& el, const auto& val) {
		bool changed = (el.curr.bytes_sent != val.sent_bytes) || (el.curr.bytes_received != val.received_bytes);
		el.curr.bytes_sent = val.sent_bytes;
		el.curr.bytes_received = val.received_bytes;
		return changed;
	});

	process_bpf_map<IPTYPE, tcp_stats_t>(fds.tcp_stats_fd, [&](auto& el, const auto& val) {
		bool changed = (el.curr.pkts_retrans != val.retransmissions) || (el.curr.pkts_sent != val.segs_out) ||
					   (el.curr.pkts_received != val.segs_in) || (el.curr.rtt != val.rtt) || (el.curr.rtt_var != val.rtt_var);

		if ((el.curr.pkts_sent > 0 && val.segs_out < el.curr.pkts_sent) ||
			(el.prev.pkts_sent > 0 && (val.segs_out - el.prev.pkts_sent) > (el.curr.bytes_sent - el.prev.bytes_sent + 4))) {
			LOG_DEBUG(
					"Suspected segs_out:{} segs_out_prev:{} bytes_out:{} bytes_out_prev:{}",
					val.segs_out,
					el.prev.pkts_sent,
					el.curr.bytes_sent,
					el.prev.bytes_sent);
		}

		if ((el.curr.pkts_received > 0 && val.segs_in < el.curr.pkts_received) ||
			(el.prev.pkts_received > 0 && (val.segs_in - el.prev.pkts_received) > (el.curr.bytes_received - el.prev.bytes_received + 4))) {
			LOG_DEBUG(
					"Suspected segs_in:{} segs_in_prev:{} bytes_in:{} bytes_in_prev:{}",
					val.segs_in,
					el.prev.pkts_received,
					el.curr.bytes_received,
					el.prev.bytes_received);
		}

		el.curr.pkts_sent = val.segs_out;
		el.curr.pkts_received = val.segs_in;
		el.curr.pkts_retrans = val.retransmissions;
		el.curr.rtt = val.rtt;
		el.curr.rtt_var = val.rtt_var;
		el.curr.throughput = val.throughput;

		return changed;
	});
}

struct TimeGuard {
	unsigned long counter{};
	unsigned ticks_per_wait_time;

	TimeGuard(unsigned time) {
		counter = ticks_per_wait_time = time * INTERVAL_DIVIDER;
	}

	bool time_elapsed() {
		if (counter >= ticks_per_wait_time) {
			counter = 0;
			return true;
		} else {
			return false;
		}
	}

	void bump() {
		counter++;
	}

	void reset() {
		counter = 0;
	}
};

std::tuple<unsigned, unsigned, unsigned> NetStat::countTcpSessions() {
	const auto& container4 = connections<ipv4_tuple_t>();
	unsigned incoming =
			std::count_if(std::begin(container4), std::end(container4), [](const auto& it) { return it.second.state.Direction == 1; });
	unsigned established =
			std::count_if(std::begin(container4), std::end(container4), [](const auto& it) { return it.second.state.Established == 1; });

	const auto& container6 = connections<ipv6_tuple_t>();
	incoming += std::count_if(std::begin(container6), std::end(container6), [](const auto& it) { return it.second.state.Direction == 1; });
	established +=
			std::count_if(std::begin(container6), std::end(container6), [](const auto& it) { return it.second.state.Established == 1; });
	return {incoming, container4.size() + container6.size() - incoming, established};
}

bool NetStat::map_loop() {
	using namespace std::literals::chrono_literals;

	TimeGuard outputCtr(exitCtrl.wait_time), logCtr(seconds(5min).count());

	while (exitCtrl.running && !config_changed) {
		update<ipv4_tuple_t>(fdsIPv4);
		update<ipv6_tuple_t>(fdsIPv6);

		clean_bpf<ipv4_tuple_t>(fdsIPv4);
		clean_bpf<ipv6_tuple_t>(fdsIPv6);

		if (kbhit || outputCtr.time_elapsed()) {
			resolveOldConnections();
			aggregate();
			const auto [passive, active, established] = countTcpSessions();
			const auto tcpSessionsStr =
					fmt::format("Number of passive tcp sessions: {}, active: {}, established: {}", passive, active, established);
			if (interactive) {
				print_human_readable();
				std::cout << tcpSessionsStr;
			} else {
				print_to_pipe();
				if (logCtr.time_elapsed()) {
					LOG_INFO(tcpSessionsStr);
				}
			}
			outputCtr.reset();
			flush();
			clean_inactive<ipv4_tuple_t>();
			clean_inactive<ipv6_tuple_t>();
			readListenPorts();
		}

		outputCtr.bump();
		logCtr.bump();
		std::unique_lock lk(exitCtrl.m);
		kbhit = false;
		exitCtrl.cv.wait_for(lk, milliseconds(1000 / INTERVAL_DIVIDER), [this] { return !exitCtrl.running || kbhit || config_changed; });
	}
	return exitCtrl.running;
}

template <typename IPTYPE>
void NetStat::clean_bpf(const bpf::bpf_fds& fds) {
	auto now = getCurrentTimeFromSteadyClock();
	std::unique_lock lock(mx_aggr);
	auto& aggr{connections<IPTYPE>()};
	for (auto it = aggr.begin(); it != aggr.end(); ++it) {
		if (it->second.state.Closed || now - it->second.update_time >= INACTIVE_TIMEOUT) {
			mapsWrapper->removeElement(fds.pid_fd, static_cast<const void*>(&it->first));
			mapsWrapper->removeElement(fds.stats_fd, static_cast<const void*>(&it->first));
			mapsWrapper->removeElement(fds.tcp_stats_fd, static_cast<const void*>(&it->first));
		}
	}
}

template<typename IPTYPE>
void NetStat::clean_inactive() {
	auto now = getCurrentTimeFromSteadyClock();
	std::unique_lock lock(mx_aggr);
	auto& aggr{connections<IPTYPE>()};
	for (auto it = aggr.begin(); it != aggr.end();) {
		if (now - it->second.update_time >= INACTIVE_TIMEOUT) {
			it = aggr.erase(it);
		} else {
			++it;
		}
	}
}

template <typename IPTYPE>
void NetStat::clean_closed(std::optional<ConnKind> kind) {
	auto& aggr{connections<IPTYPE>()};
	for (auto it = aggr.begin(); it != aggr.end();) {
		const bool match = !kind || it->second.state.Direction == static_cast<int>(*kind);

		if (it->second.state.Closed && match) {
			it = aggr.erase(it);
		} else {
			++it;
		}
	}
}

template <typename IPTYPE, typename EventIPTYPE>
bool NetStat::event(const EventIPTYPE& evt) {
	auto key{eventToTuple(evt)};

	if (key.sport == 0) {
		LOG_DEBUG("Event src port = 0 for {} ", to_string(evt));
		return true;
	}

	if (evt.type != TCP_EVENT_TYPE_CONNECT && evt.type != TCP_EVENT_TYPE_ACCEPT && evt.type != TCP_EVENT_TYPE_CLOSE) {
		return false;
	}

	const auto time = bpfTimeToSystemTime(evt.timestamp);

	std::unique_lock lock(mx_aggr);
	auto& el = connections<IPTYPE>()[key];

	if (el.state.Closed == 1) {
		LOG_INFO("Event on closed connection {}", to_string(evt));
	}
	el.pid = evt.pid;
	el.update_time = getCurrentTimeFromSteadyClock();

	switch (evt.type) {
	case TCP_EVENT_TYPE_CONNECT:
		el.start = time;
		el.state.Established = 1;
		el.state.Direction = 0;
		el.state.Closed = 0;
		break;
	case TCP_EVENT_TYPE_ACCEPT:
		el.start = time;
		el.state.Established = 1;
		el.state.Direction = 1;
		el.state.Closed = 0;
		break;
	case TCP_EVENT_TYPE_CLOSE:
		el.end = time;
		el.state.Closed = 1;
		break;
	default:
		return false;
	}

	return true;
}

void NetStat::eventIpv4(const tcp_ipv4_event_t& evt) {
	return static_cast<void>(event<ipv4_tuple_t>(evt));
}
void NetStat::eventIpv6(const tcp_ipv6_event_t& evt) {
	return static_cast<void>(event<ipv6_tuple_t>(evt));
}

void NetStat::flush() {
	*os << " " << std::endl;
	logging::getLogger()->flush();
}

template <typename IPTYPE>
void NetStat::set_prev_metrics() {
	std::unique_lock lock(mx_aggr);
	auto& aggr = connections<IPTYPE>();

	for (auto& [tup, stats] : aggr) {
		stats.prev.bytes_received = stats.curr.bytes_received;
		stats.prev.bytes_sent = stats.curr.bytes_sent;
		stats.prev.pkts_retrans = stats.curr.pkts_retrans;
		stats.prev.pkts_sent = stats.curr.pkts_sent;
		stats.prev.pkts_received = stats.curr.pkts_received;
		stats.prev.rtt = stats.curr.rtt;
		stats.prev.rtt_var = stats.curr.rtt_var;
		stats.prev.throughput = stats.curr.throughput;
	}
}

template <typename IPTYPE>
void NetStat::print(std::optional<ConnKind> kind) {
	auto logger = logging::getLogger();
	std::unique_lock lock(mx_aggr);
	const std::unordered_map<IPTYPE, Connection> aggr = connections<IPTYPE>();
	clean_closed<IPTYPE>(kind);
	lock.unlock();
	std::stringstream buf;

	for (auto it = aggr.begin(); it != aggr.end(); ++it) {
		const bool match = !kind || it->second.state.Direction == static_cast<int>(*kind);
		if (!match) {
			continue;
		}

		buf.str("");
		auto wall_now = getCurrentTimeFromSystemClock();
		Stats delta = cfg.deltaMetricsEnabled() ? calc_delta(it->second.curr, it->second.prev, it->first) : it->second.curr;

		buf << std::right
			<< std::setw(12) << duration_cast<seconds>(wall_now.time_since_epoch()).count()
			<< it->first
			<< std::setw(12) << it->second.pid
			<< std::setw(12) << it->first.netns
			<< it->second.state
			<< std::setw(22) << delta.bytes_sent + addAvgHeaderSize<IPTYPE>( delta.pkts_sent, cfg.addHeadersToMetrics())
			<< std::setw(22) << delta.bytes_received + addAvgHeaderSize<IPTYPE>( delta.pkts_received, cfg.addHeadersToMetrics() )
		  	<< std::setw(22) << delta.pkts_sent
			<< std::setw(22) << delta.pkts_received
			<< std::setw(22) << delta.pkts_retrans
			<< std::setw(12) << delta.rtt
			<< std::setw(12) << delta.rtt_var;

		uint64_t start_sec{}, duration_sec{};
		if (it->second.state.Established) {
			auto end = (it->second.end != system_clock::time_point{}) ? it->second.end : wall_now;
			auto duration = duration_cast<seconds>(end - it->second.start);
			start_sec = duration_cast<seconds>(it->second.start.time_since_epoch()).count();
			duration_sec = duration.count();
		} else {
			logger->warn("Unknown server for {}", to_string(it->first));
		}

		buf << " " << start_sec << " " << duration_sec;
		if (cfg.throughputEnabled()) {
			buf << " " << delta.throughput;
		}

		*os << buf.str() << std::endl;
		if (logger->should_log(spdlog::level::trace)) {
			logger->trace(buf.str());
		}
	}
}

void NetStat::print_to_pipe() {
	print<ipv4_tuple_t>(std::nullopt);
	print<ipv6_tuple_t>(std::nullopt);
	set_prev_metrics<ipv4_tuple_t>();
	set_prev_metrics<ipv6_tuple_t>();
}

std::ostream& NetStat::printHeader(std::ostream& os) {
	os << std::left << std::setw(ADDRESS_FIELD_WIDTH) << "local address <-> remote address" << std::setw(MIN_FIELD_WIDTH) << "pid"
	   << std::setw(field_width) << "bytes sent" << std::setw(field_width) << "bytes received " << std::setw(MIN_FIELD_WIDTH) << "rtt"
	   << std::setw(MIN_FIELD_WIDTH) << "rtt_var";
	if (cfg.throughputEnabled()) {
		os << std::setw(field_width) << "throughput";
	}
	return os;
}

template <typename IPTYPE>
void print_human_readable(
		const std::unordered_map<IPTYPE, Connection>& aggr, ConnKind direction, int field_width, std::ostream& os, bool filter_loopback, bool tput) {
	ConnectionDirection dirconn = (direction == ConnKind::Server) ? ConnectionDirection::Incoming : ConnectionDirection::Outgoing;

	for (auto& [tup, stats] : aggr) {
		if (filter_loopback && shouldFilter(tup)) {
			continue;
		}
		if (stats.state.Direction != static_cast<int>(direction)) {
			continue;
		}

		os << std::setw(ADDRESS_FIELD_WIDTH) << to_string(tup, dirconn) << std::setw(MIN_FIELD_WIDTH) << stats.pid << std::setw(field_width)
		   << short_num(stats.curr.bytes_sent, "B") << std::setw(field_width) << short_num(stats.curr.bytes_received, "B")
		   << std::setw(MIN_FIELD_WIDTH) << fmt::format("{} us", stats.curr.rtt) << std::setw(MIN_FIELD_WIDTH)
		   << fmt::format("{} us", stats.curr.rtt_var);
		if (tput) {
			os << std::setw(field_width) << short_num(stats.curr.throughput, "B/s");
		}
		os << '\n';
	}
}

void NetStat::print_human_readable(ConnKind direction) {
	std::unique_lock lock(mx_aggr);
	print_human_readable<ipv4_tuple_t>(aggr_, direction, field_width, *os, cfg.filterLoopback(), cfg.throughputEnabled());
	print_human_readable<ipv6_tuple_t>(aggr6_, direction, field_width, *os, cfg.filterLoopback(), cfg.throughputEnabled());
	clean_closed<ipv4_tuple_t>(direction);
	clean_closed<ipv6_tuple_t>(direction);
}

void NetStat::print_human_readable() {
	printHeader(*os) << "\n";
	print_human_readable(ConnKind::Client);
	print_human_readable(ConnKind::Server);
	set_prev_metrics<ipv4_tuple_t>();
	set_prev_metrics<ipv6_tuple_t>();
}

template <typename IPTYPE>
void NetStat::readListenPorts(const tcpTable<IPTYPE>& tblisten) {
	auto& lports = listenPorts<IPTYPE>();
	lports.clear();
	for (auto& [inode, tuple] : tblisten) {
		lports.insert({tuple.ep, tuple.pid});
	}
}

void NetStat::readListenPorts() {
	readListenPorts<ipv4_tuple_t>(readTcpTable("/proc", cfg.filterLoopback()));
	readListenPorts<ipv6_tuple_t>(readTcpTable6("/proc", cfg.filterLoopback()));
}

template <typename IPTYPE>
void NetStat::resolveOldConnectionsImpl() {
	auto& listenports{listenPorts<IPTYPE>()};
	auto& aggr{connections<IPTYPE>()};

	for (auto& [sock, data] : aggr) {

		if (data.state.Established == 1) {
			continue;
		}
		IPTYPE listenSock{};
		listenSock.sport = sock.sport;
		listenSock.netns = sock.netns;
		if constexpr (std::is_same_v<IPTYPE, ipv4_tuple_t>) {
			listenSock.saddr = sock.saddr;
		} else {
			listenSock.saddr_l = sock.saddr_l;
			listenSock.saddr_h = sock.saddr_h;
		}

		auto it = listenports.find(listenSock);
		if (it != listenports.end()) {
			data.state.Direction = 1;
			data.state.Established = 1;
			continue;
		}
		if constexpr (std::is_same_v<IPTYPE, ipv4_tuple_t>) {
			listenSock.saddr = 0;
		} else {
			listenSock.saddr_l = 0;
			listenSock.saddr_h = 0;
		}

		it = listenports.find(listenSock);
		if (it != listenports.end()) {
			data.state.Direction = 1;
		}
		data.state.Established = 1;
	}
}

void NetStat::resolveOldConnections() {
	std::unique_lock lock(mx_aggr);
	resolveOldConnectionsImpl<ipv4_tuple_t>();
	resolveOldConnectionsImpl<ipv6_tuple_t>();
}

void NetStat::init(bpf::Ibpf& ebpf) {
	// wrapper just wraps syscalls so using it is thread-safe
	static bpf::BPFMapsWrapper wrapper;
	mapsWrapper = &wrapper;

	fdsIPv4 = getIPv4Fds(ebpf);
	if (fdsIPv4.isInvalid()) {
		throw std::invalid_argument("invalid fds for ipv4 maps");
	}

	fdsIPv6 = getIPv6Fds(ebpf);
	if (fdsIPv6.isInvalid()) {
		throw std::invalid_argument("invalid fds for ipv6 maps");
	}

	readListenPorts();
}

system_clock::time_point NetStat::getCurrentTimeFromSystemClock() const {
	return system_clock::now();
}

steady_clock::time_point NetStat::getCurrentTimeFromSteadyClock() const {
	return steady_clock::now();
}

NetStat::NetStat(config::ExitCtrl& e, const config::Configuration& c) : cfg(c), exitCtrl(e), os(&std::cout) {
	interactive = ((isatty(STDIN_FILENO) == 1) && !c.noninteractiveEnabled());
	if (interactive) {
		int window_width = getWindowWidth();
		field_width = window_width / 10;
		if (field_width < MIN_FIELD_WIDTH) {
			field_width = MIN_FIELD_WIDTH;
		}
	}

	if (c.throughputEnabled()) {
		LOG_INFO("Throughput enabled");
	}
}

NetStat::~NetStat() {
}

void netstat::NetStat::set_max_map_size(uint32_t size) {
	max_map_size = size;
}

void NetStat::set_kbhit() {
	std::unique_lock ul(exitCtrl.m);
	kbhit = true;
	ul.unlock();
	exitCtrl.cv.notify_all();
}

void NetStat::on_config_change() {
	std::unique_lock lock(exitCtrl.m);
	config_changed = true;
	lock.unlock();
	exitCtrl.cv.notify_all();
}

void NetStat::aggregate() {
	//no aggregation, to defined in derived class
}

template <typename IPTYPE>
std::unordered_map<IPTYPE, Connection> NetStat::filterServerAggrs() {
	std::unordered_map<IPTYPE, Connection> result;
	std::unique_lock lock(mx_aggr);
	auto& aggr = connections<IPTYPE>();
	for (auto& [tup, stats] : aggr) {
		if (stats.state.Direction != 1) {
			continue;
		}
		result.emplace(tup, stats);
	}
	clean_closed<IPTYPE>(ConnKind::Server);
	return result;
}

template void NetStat::update<ipv4_tuple_t>(const bpf::bpf_fds&);
template void NetStat::update<ipv6_tuple_t>(const bpf::bpf_fds&);
template void NetStat::set_prev_metrics<ipv4_tuple_t>();
template void NetStat::set_prev_metrics<ipv6_tuple_t>();
template void NetStat::clean_closed<ipv4_tuple_t>(std::optional<ConnKind>);
template void NetStat::clean_closed<ipv6_tuple_t>(std::optional<ConnKind>);
template std::unordered_map<ipv4_tuple_t, Connection> NetStat::filterServerAggrs<ipv4_tuple_t>();
template std::unordered_map<ipv6_tuple_t, Connection> NetStat::filterServerAggrs<ipv6_tuple_t>();
} // namespace netstat

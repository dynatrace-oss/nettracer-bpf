/*
 * Copyright 2026 Dynatrace LLC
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
#include "bpf_maps_processing_testing.h"
#include "configuration.h"
#include "connectivity_stats.h"
#include <algorithm>
#include <gtest/gtest.h>
#include <memory>
#include <spdlog/sinks/null_sink.h>
#include <sstream>

using namespace netstat;
using namespace std::string_literals;
using testing::Return;

class TestConnectivityStats : public ConnectivityStats {
public:
	explicit TestConnectivityStats(config::ExitCtrl& e, bpf::BPFMapsWrapper* mapsWrapper, std::ostream* os, config::Configuration& c)
			: ConnectivityStats(e, c) {
		this->mapsWrapper = mapsWrapper;
		this->os = os;
	}

	MOCK_METHOD(system_clock::time_point, getCurrentTimeFromSystemClock, (), (const, override));
	MOCK_METHOD(steady_clock::time_point, getCurrentTimeFromSteadyClock, (), (const, override));

	using ConnectivityStats::aggregate;
	using ConnectivityStats::clean_bpf;
	using ConnectivityStats::clean_closed;
	using ConnectivityStats::clean_inactive;
	using ConnectivityStats::connections;
	using ConnectivityStats::disableIpv6acceptsipv4;
	using ConnectivityStats::listenPorts;
	using ConnectivityStats::print_to_pipe;
	using ConnectivityStats::resolveOldConnections;
	using ConnectivityStats::servers;
	using ConnectivityStats::update;
};

class ConnectivityStatsTest : public BPFMapsProcessingTest {
protected:
	void SetUp() override {
		exitCtrl = std::make_unique<config::ExitCtrl>();
		netstat = std::make_unique<TestConnectivityStats>(*exitCtrl, &mockMapsWrapper, &os, config);
		sock.sport = 22;
		sock.netns = 0xf00001;
		sock.dport = 4343;
		sock.saddr = 0x1111;
		sock.daddr = 0x6611;
		sock6.netns = 0xf00002;
		sock6.sport = 33;
		sock6.dport = 4346;
		sock6.saddr_h = 0x1111;
		sock6.saddr_l = 0x2222;
		sock6.daddr_h = 0x6611;
		sock6.daddr_l = 0x6622;

		spdlog::drop(logging::LOGGER_NAME);
		auto sink = std::make_shared<spdlog::sinks::null_sink_mt>();
		auto logger = std::make_shared<spdlog::logger>(logging::LOGGER_NAME, sink);
		spdlog::register_logger(logger);
	}

	void TearDown() override {
		netstat.reset();
	}

	config::Configuration config;
	std::unique_ptr<config::ExitCtrl> exitCtrl;
	std::ostringstream os;
	std::unique_ptr<TestConnectivityStats> netstat;
	ipv4_tuple_t sock{};
	ipv6_tuple_t sock6{};
};

TEST_F(ConnectivityStatsTest, printClients) {
	EXPECT_CALL(*netstat, getCurrentTimeFromSystemClock).Times(1);
	std::unordered_map<ipv4_tuple_t, netstat::Connection>& aggr = netstat->connections<ipv4_tuple_t>();
	aggr.emplace(sock, netstat::Connection{10, 12, State{1}});
	netstat->aggregate();
	netstat->print_to_pipe();
	auto str = os.str();
	size_t newlines = std::count(str.begin(), str.end(), '\n');
	EXPECT_EQ(newlines, 1u);
	std::istringstream iss(str);

	size_t count = 0;
	std::string word;
	while (iss >> word)
		++count;

	EXPECT_EQ(count, 19u); // 19 field should be printed
}

TEST_F(ConnectivityStatsTest, printServer) {
	EXPECT_CALL(*netstat, getCurrentTimeFromSystemClock).Times(1);
	std::unordered_map<ipv4_tuple_t, netstat::Connection>& aggr = netstat->connections<ipv4_tuple_t>();
	netstat::Connection conn{ 101, 122, State{ .Established = 1, .Direction = 1}};
	aggr.emplace(sock, conn);
	netstat->aggregate();
	netstat->print_to_pipe();
	auto str = os.str();
	size_t newlines = std::count(str.begin(), str.end(), '\n');
	EXPECT_EQ(newlines, 1u);
	std::istringstream iss(str);

	size_t count = 0;
	std::string word;
	while (iss >> word)
		++count;

	EXPECT_EQ(count, 20u); // 20 field should be printed
}

TEST_F(ConnectivityStatsTest, printClientsandServers) {
	EXPECT_CALL(*netstat, getCurrentTimeFromSystemClock).Times(2);
	std::unordered_map<ipv4_tuple_t, netstat::Connection>& aggr = netstat->connections<ipv4_tuple_t>();
	aggr.emplace(sock, netstat::Connection{10, 12, State{.Established = 1}});
	sock.dport = 33;
	aggr.emplace(sock, netstat::Connection{10, 12, State{.Established = 1, .Direction = 1}});
	netstat->aggregate();
	netstat->print_to_pipe();
	auto str = os.str();
	size_t newlines = std::count(str.begin(), str.end(), '\n');
	EXPECT_EQ(newlines, 2u);
}

TEST_F(ConnectivityStatsTest, aggregate2Servers) {
	EXPECT_CALL(*netstat, getCurrentTimeFromSystemClock).Times(1);
	std::unordered_map<ipv4_tuple_t, netstat::Connection>& aggr = netstat->connections<ipv4_tuple_t>();
	netstat::Connection conn{101, 122, State{.Established = 1, .Direction = 1 }};
	conn.curr.bytes_sent = 100;
	aggr.emplace(sock, conn);
	sock.dport = 55555;
	aggr.emplace(sock, conn);
	netstat->aggregate();
	EXPECT_EQ(aggr.size(), 2u);
	EXPECT_EQ(netstat->servers<ipv4_tuple_t>().size(), 1u);
	EXPECT_EQ(netstat->servers<ipv4_tuple_t>().begin()->second.bytes_sent, 200u);
	netstat->print_to_pipe();
	auto str = os.str();
	size_t newlines = std::count(str.begin(), str.end(), '\n');
	EXPECT_EQ(newlines, 1u);
}

TEST_F(ConnectivityStatsTest, closedAreRemoved) {
	std::unordered_map<ipv4_tuple_t, netstat::Connection>& aggr = netstat->connections<ipv4_tuple_t>();
	netstat::Connection conn{ 101, 122, State{ .Established = 1, .Direction = 1, .Closed = 1}};
	conn.curr.bytes_sent = 100;

	aggr.emplace(sock, conn);
	EXPECT_EQ(aggr.size(), 1u);
	netstat->aggregate();
	ASSERT_EQ(netstat->servers<ipv4_tuple_t>().size(), 1u);
	EXPECT_EQ(netstat->servers<ipv4_tuple_t>().begin()->second.bytes_sent, 100u);
}

TEST_F(ConnectivityStatsTest, connectivityEvent) {
	EXPECT_CALL(*netstat, getCurrentTimeFromSteadyClock).Times(1);
	tcp_ipv4_event_t evt{1, 1, TCP_EVENT_TYPE_SYN_ATTEMPT , 100, sock.saddr, sock.daddr, sock.sport, sock.dport, sock.netns, 100};
	std::unordered_map<ipv4_tuple_t, netstat::Connection>& aggr = netstat->connections<ipv4_tuple_t>();
	netstat::Connection conn{100, 122, State{.Established = 1, .Direction = 1, .Closed = 1}};
	conn.curr.bytes_sent = 100;
    aggr.emplace(sock, conn);
	netstat->eventIpv4(evt);
	netstat->aggregate();
	ASSERT_EQ(netstat->servers<ipv4_tuple_t>().size(), 1u);
	EXPECT_EQ(netstat->servers<ipv4_tuple_t>().begin()->second.connection_attempts, 1u);
	EXPECT_EQ(netstat->servers<ipv4_tuple_t>().begin()->second.bytes_sent, 100u);
}

TEST_F(ConnectivityStatsTest,  resolvePidsFullSaddr) {
	EXPECT_CALL(*netstat, getCurrentTimeFromSteadyClock).Times(1);
	tcp_ipv4_event_t evt{1, 1, TCP_EVENT_TYPE_SYN_ATTEMPT, 100, sock.saddr, sock.daddr, sock.sport, sock.dport, sock.netns, 100};
	auto& lports = netstat->listenPorts<ipv4_tuple_t>();
	sock.dport = 0;
	sock.daddr = 0;
	const uint32_t pid = 22222;
	lports.emplace(sock, pid);
	netstat->eventIpv4(evt);
	netstat->resolveOldConnections();
	ASSERT_EQ(netstat->servers<ipv4_tuple_t>().size(), 1u);
	EXPECT_EQ(netstat->servers<ipv4_tuple_t>().begin()->second.pid, pid);
}

TEST_F(ConnectivityStatsTest, resolvePidsZeroSaddr) {
	EXPECT_CALL(*netstat, getCurrentTimeFromSteadyClock).Times(1);
	tcp_ipv4_event_t evt{1, 1, TCP_EVENT_TYPE_SYN_ATTEMPT, 100, sock.saddr, sock.daddr, sock.sport, sock.dport, sock.netns, 100};
	auto& lports = netstat->listenPorts<ipv4_tuple_t>();
	sock.dport = 0;
	sock.daddr = 0;
	sock.saddr = 0;
	const uint32_t pid = 22222;
	lports.emplace(sock, pid);
	netstat->eventIpv4(evt);
	netstat->resolveOldConnections();
	ASSERT_EQ(netstat->servers<ipv4_tuple_t>().size(), 1u);
	EXPECT_EQ(netstat->servers<ipv4_tuple_t>().begin()->second.pid, pid);
}

TEST_F(ConnectivityStatsTest, resolvePidsOtherNamespaceFails) {
	EXPECT_CALL(*netstat, getCurrentTimeFromSteadyClock).Times(1);
	tcp_ipv4_event_t evt{1, 1, TCP_EVENT_TYPE_SYN_ATTEMPT, 100, sock.saddr, sock.daddr, sock.sport, sock.dport, sock.netns, 100};
	auto& lports = netstat->listenPorts<ipv4_tuple_t>();
	sock.dport = 0;
	sock.daddr = 0;
	sock.saddr = 0;
	sock.netns = 1;
	const uint32_t pid = 22222;
	lports.emplace(sock, pid);
	netstat->eventIpv4(evt);
	netstat->resolveOldConnections();
	ASSERT_EQ(netstat->servers<ipv4_tuple_t>().size(), 1u);
	EXPECT_EQ(netstat->servers<ipv4_tuple_t>().begin()->second.pid, 0);
}

TEST_F(ConnectivityStatsTest, resolveIpv4PidsZeroSaddrFromIpv6) {
	EXPECT_CALL(*netstat, getCurrentTimeFromSteadyClock).Times(1);
	tcp_ipv4_event_t evt{1, 1, TCP_EVENT_TYPE_SYN_ATTEMPT, 100, sock.saddr, sock.daddr, sock.sport, sock.dport, sock.netns, 100};
	auto& lports = netstat->listenPorts<ipv6_tuple_t>();
	ipv6_tuple_t lsock{.sport = sock.sport, .netns = sock.netns};
	const uint32_t pid = 22222;
	lports.emplace(lsock, pid);
	netstat->eventIpv4(evt);
	netstat->resolveOldConnections();
	ASSERT_EQ(netstat->servers<ipv4_tuple_t>().size(), 1u);
	EXPECT_EQ(netstat->servers<ipv4_tuple_t>().begin()->second.pid, pid);
}

TEST_F(ConnectivityStatsTest, resolveIpv4PidsZeroSaddrFromIpv6Disabled) {
	EXPECT_CALL(*netstat, getCurrentTimeFromSteadyClock).Times(1);
	tcp_ipv4_event_t evt{1, 1, TCP_EVENT_TYPE_SYN_ATTEMPT, 100, sock.saddr, sock.daddr, sock.sport, sock.dport, sock.netns, 100};
	auto& lports = netstat->listenPorts<ipv6_tuple_t>();
	ipv6_tuple_t lsock{.sport = sock.sport, .netns = sock.netns};
	const uint32_t pid = 22222;
	lports.emplace(lsock, pid);
	netstat->disableIpv6acceptsipv4();
	netstat->eventIpv4(evt);
	netstat->resolveOldConnections();
	ASSERT_EQ(netstat->servers<ipv4_tuple_t>().size(), 1u);
	EXPECT_EQ(netstat->servers<ipv4_tuple_t>().begin()->second.pid, 0);
}

TEST_F(ConnectivityStatsTest, resolvedPidsNotOverwrittenInAggregate) {
	EXPECT_CALL(*netstat, getCurrentTimeFromSteadyClock).Times(2);
	tcp_ipv4_event_t evt{1, 1, TCP_EVENT_TYPE_SYN_ATTEMPT, 100, sock.saddr, sock.daddr, sock.sport, sock.dport, sock.netns, 100};
	auto& lports = netstat->listenPorts<ipv4_tuple_t>();
	auto lsock = sock;
	lsock.dport = 0;
	lsock.daddr = 0;
	const uint32_t pid = 22222;
	lports.emplace(lsock, pid);
	netstat->eventIpv4(evt);
	netstat->resolveOldConnections();
	ASSERT_EQ(netstat->servers<ipv4_tuple_t>().size(), 1u);
	EXPECT_EQ(netstat->servers<ipv4_tuple_t>().begin()->second.pid, pid);
	netstat::Connection conn{0, 0, State{.Established = 1, .Direction = 1 }};
	netstat->eventIpv4(evt);
	std::unordered_map<ipv4_tuple_t, netstat::Connection>& aggr = netstat->connections<ipv4_tuple_t>();
	aggr.emplace(sock, conn);
	netstat->aggregate();
	ASSERT_EQ(netstat->servers<ipv4_tuple_t>().size(), 1u);
	EXPECT_EQ(netstat->servers<ipv4_tuple_t>().begin()->second.pid, pid);
}

TEST_F(ConnectivityStatsTest, resolvePidsFullSaddrIpv6) {
	EXPECT_CALL(*netstat, getCurrentTimeFromSteadyClock).Times(1);
	tcp_ipv6_event_t evt{1, 1, TCP_EVENT_TYPE_SYN_ATTEMPT, 0, 100, sock6.saddr_h, sock6.saddr_l, sock6.daddr_h, sock6.daddr_l, sock6.sport, sock6.dport, sock6.netns};
	auto& lports = netstat->listenPorts<ipv6_tuple_t>();
	sock6.dport = 0;
	sock6.daddr_h = sock6.daddr_l = 0;
	const uint32_t pid = 22222;
	lports.emplace(sock6, pid);
	netstat->eventIpv6(evt);
	netstat->resolveOldConnections();
	ASSERT_EQ(netstat->servers<ipv6_tuple_t>().size(), 1u);
	EXPECT_EQ(netstat->servers<ipv6_tuple_t>().begin()->second.pid, pid);
}

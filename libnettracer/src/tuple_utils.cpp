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
#include "tuple_utils.h"
#include "proc_tcp.h"
#include "stats.h"
#include <arpa/inet.h>
#include <fmt/core.h>
#include <functional>
#include <iomanip>
#include <iostream>
#include <netinet/in.h>

namespace {

constexpr std::array<const char*, 3> directionSigns = {"--", "<-", "->"};
constexpr std::array<const char*, 6> eventTypeToName = {"connect", "accept", "close", "syn", "rst", "drop"};
}

std::string ipv6_to_string(uint64_t h, uint64_t l) {
	uint64_t addr[] = {h, l};
	char buff[48];
	return "[" + std::string(inet_ntop(AF_INET6, &addr, buff, sizeof(buff))) + "]";
}

std::string ipv4_to_string(uint32_t ip) {
	char buff[16];
	return std::string(inet_ntop(AF_INET, &ip, buff, sizeof(buff)));
}

std::string to_string(const ipv4_tuple_t& tuple, ConnectionDirection direction) {
	std::string dportstr = (tuple.dport) ? std::to_string(tuple.dport) : "*";
	return fmt::format(
			"{:>15}:{:<5} {:^2} {:>15}:{:<5} [{:>8x}]",
			ipv4_to_string(tuple.saddr),
			tuple.sport,
			directionSigns[static_cast<size_t>(direction)],
			ipv4_to_string(tuple.daddr),
			dportstr,
			tuple.netns);
}

std::string to_string(const ipv6_tuple_t& tuple, ConnectionDirection direction) {
	std::string dportstr = (tuple.dport) ? std::to_string(tuple.dport) : "*";
	return fmt::format(
			"{:>20}:{:<5} {:^2} {:>20}:{:<5} [{:>8x}]",
			ipv6_to_string(tuple.saddr_h, tuple.saddr_l),
			tuple.sport,
			directionSigns[static_cast<size_t>(direction)],
			ipv6_to_string(tuple.daddr_h, tuple.daddr_l),
			dportstr,
			tuple.netns);
}

std::string to_string(const tcp_ipv4_event_t& tuple) {
	ConnectionDirection direction{ConnectionDirection::Unknown};
	if (tuple.type == TCP_EVENT_TYPE_ACCEPT || tuple.type == TCP_EVENT_TYPE_SYN_ATTEMPT) {
		direction = ConnectionDirection::Incoming;
	} else if (tuple.type == TCP_EVENT_TYPE_CONNECT) {
		direction = ConnectionDirection::Outgoing;
	}

	std::string etype = eventTypeToName[tuple.type];

	auto desc = fmt::format(
			"type: {} {}:{:d} {} {}:{:d} NS:{:x} PID:{:d}",
			etype,
			ipv4_to_string(tuple.saddr),
			tuple.sport,
			directionSigns[static_cast<size_t>(direction)],
			ipv4_to_string(tuple.daddr),
			tuple.dport,
			tuple.netns,
			tuple.pid);

	return (tuple.type == TCP_EVENT_TYPE_SYN_ATTEMPT) ? desc + fmt::format(" synqueuelen: {}", tuple.synqueuelen) : desc;
}

std::string to_string(const tcp_ipv6_event_t& tuple) {
	ConnectionDirection direction{ConnectionDirection::Unknown};
	if (tuple.type == TCP_EVENT_TYPE_ACCEPT || tuple.type == TCP_EVENT_TYPE_SYN_ATTEMPT) {
		direction = ConnectionDirection::Incoming;
	} else if (tuple.type == TCP_EVENT_TYPE_CONNECT) {
		direction = ConnectionDirection::Outgoing;
	}

	std::string etype = eventTypeToName[tuple.type];

	auto desc = fmt::format(
			"type: {} {}:{:d} {} {}:{:d} NS:{:x} PID:{:d}",
			etype,
			ipv6_to_string(tuple.saddr_h, tuple.saddr_l),
			tuple.sport,
			directionSigns[static_cast<size_t>(direction)],
			ipv6_to_string(tuple.daddr_h, tuple.daddr_l),
			tuple.dport,
			tuple.netns,
			tuple.pid);

	return (tuple.type == TCP_EVENT_TYPE_SYN_ATTEMPT) ? desc + fmt::format(" synqueuelen: {}", tuple.synqueuelen) : desc;
}

ipv4_tuple_t eventToTuple(const tcp_ipv4_event_t& evt) {
	ipv4_tuple_t tup;
	tup.saddr = evt.saddr;
	tup.daddr = evt.daddr;
	tup.sport = evt.sport;
	tup.dport = evt.dport;
	tup.netns = evt.netns;
	return tup;
}

ipv6_tuple_t eventToTuple(const tcp_ipv6_event_t& evt) {
	ipv6_tuple_t tup;
	tup.saddr_h = evt.saddr_h;
	tup.saddr_l = evt.saddr_l;
	tup.daddr_h = evt.daddr_h;
	tup.daddr_l = evt.daddr_l;
	tup.sport = evt.sport;
	tup.dport = evt.dport;
	tup.netns = evt.netns;
	return tup;
}

uint64_t swap_uint32_t(uint64_t addrpart) {
	uint64_t hpart = static_cast<uint32_t>(addrpart >> 32);
	uint64_t lpart = static_cast<uint32_t>(addrpart);
	return uint64_t{(hpart) | (lpart << 32)};
}

static bool shouldFilter(const uint32_t key) {
#ifdef __TARGET_ARCH_x86
	constexpr uint32_t loopback = 0x0000007f;
	return ((key & loopback) == loopback);
#else
	constexpr uint32_t loopback = 0x7f000000;
	return ((htonl(key) & loopback) == loopback);
#endif
}

bool shouldFilter(const ipv4_tuple_t key) {
	return shouldFilter(key.saddr);
}

bool isIpv4MappedIpv6(uint64_t addr_l, uint64_t addr_h) {
	if (addr_h != 0) {
		return false;
	}
#ifdef __TARGET_ARCH_x86
	uint64_t mask = 0x00000000ffff0000;
	return (addr_l & mask) == mask;
#else
	uint64_t mask = 0xffff00000000;
	return (addr_l & mask) == mask;
#endif
}

bool shouldFilter(const ipv6_tuple_t key) {
	if (isIpv4MappedIpv6(key.saddr_l, key.saddr_h)) {
#ifdef __TARGET_ARCH_x86
		uint32_t ipv4 = static_cast<uint32_t>(key.saddr_l >> 32);
#else
		uint32_t ipv4 = static_cast<uint32_t>(key.saddr_l);
#endif
		return shouldFilter(ipv4);
	}

	// ::1 loopback only
#ifdef __TARGET_ARCH_x86
	return key.saddr_h == 0 && key.saddr_l == 0x0100000000000000ULL;
#else
	return key.saddr_h == 0 && key.saddr_l == 0x0000000000000001ULL;
#endif
}

static uint32_t ipv4FromMapped(uint64_t adddrl) {
	const uint64_t mask = 0xffffffff00000000;
	return static_cast<uint32_t>((adddrl & mask) >> 32);
}

ipv4_tuple_t convertMappedIpv6Tuple(const ipv6_tuple_t ipv6) {
	ipv4_tuple_t ipv4{ipv4FromMapped(ipv6.saddr_l), ipv4FromMapped(ipv6.daddr_l), ipv6.sport, ipv6.dport, ipv6.netns};
	return ipv4;
}

std::ostream& operator<<(std::ostream& os, const ipv4_tuple_t& tup) {
	constexpr unsigned PROTO_BIT_IPV4{0};
	os << ' ' << PROTO_BIT_IPV4 << ' ' << std::uppercase << std::hex << std::setfill('0') << std::setw(8) << tup.saddr << ' '
	   << std::setw(4) << tup.sport << ' ' << PROTO_BIT_IPV4 << ' ' << std::setw(8) << tup.daddr << ' ' << std::setw(4) << tup.dport
	   << std::dec << ' ' << std::setfill(' ');
	return os;
}

std::ostream& operator<<(std::ostream& os, const ipv6_tuple_t& tup) {
	constexpr unsigned PROTO_BIT_IPV6{1};
	if (!isIpv4MappedIpv6(tup.saddr_l, tup.saddr_h)) {
		os << ' ' << PROTO_BIT_IPV6 << ' ' << std::uppercase << std::hex << std::setfill('0') << std::setw(16) << tup.saddr_h
		   << std::setw(16) << tup.saddr_l << ' ' << std::setw(4) << tup.sport << ' ' << PROTO_BIT_IPV6 << ' ' << std::setw(16)
		   << tup.daddr_h << std::setw(16) << tup.daddr_l << ' ' << std::setw(4) << tup.dport << std::setfill(' ') << std::dec << ' ';
	} else {
		ipv4_tuple_t ipv4Tup = convertMappedIpv6Tuple(tup);
		os << ipv4Tup;
	}
	return os;
}

std::string short_num(uint64_t v, std::string_view unit) {
	std::string_view separator =  unit.empty() ? "" : " ";
	if (v < 1000)
		return fmt::format("{}{}{}", v, separator, unit);
	if (v < 1'000'000)
		return fmt::format("{:.1f}{}K{}", v / 1e3, separator, unit);
	if (v < 1'000'000'000)
		return fmt::format("{:.1f}{}M{}", v / 1e6, separator, unit);
	return fmt::format("{:.1f}{}G{}", v / 1e9, separator, unit);
}

#define PRINT_BIT(field) ((s.field) ? "1" : "0")

std::ostream& operator<<(std::ostream& os, const netstat::State& s) {
	os << " " << PRINT_BIT(Established) << PRINT_BIT(Direction) << PRINT_BIT(Closed) << PRINT_BIT(Aggregated) << " ";
	return os;
}

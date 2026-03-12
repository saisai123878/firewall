package com.firewall.service;

import com.firewall.model.Action;
import com.firewall.model.Protocol;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Tracks firewall statistics such as packet counts, allowed/denied totals,
 * and per-protocol breakdowns.
 */
public class FirewallStatistics {

    private final AtomicLong totalPackets = new AtomicLong(0);
    private final AtomicLong allowedPackets = new AtomicLong(0);
    private final AtomicLong deniedPackets = new AtomicLong(0);
    private final Map<Protocol, AtomicLong> protocolCounts = new ConcurrentHashMap<>();
    private final Map<String, AtomicLong> topBlockedSources = new ConcurrentHashMap<>();

    /**
     * Record a packet evaluation result.
     */
    public void recordPacket(Action action, Protocol protocol, String sourceIp) {
        totalPackets.incrementAndGet();

        if (action == Action.ALLOW) {
            allowedPackets.incrementAndGet();
        } else {
            deniedPackets.incrementAndGet();
            topBlockedSources.computeIfAbsent(sourceIp, k -> new AtomicLong(0))
                    .incrementAndGet();
        }

        protocolCounts.computeIfAbsent(protocol, k -> new AtomicLong(0))
                .incrementAndGet();
    }

    public long getTotalPackets() {
        return totalPackets.get();
    }

    public long getAllowedPackets() {
        return allowedPackets.get();
    }

    public long getDeniedPackets() {
        return deniedPackets.get();
    }

    public Map<Protocol, AtomicLong> getProtocolCounts() {
        return Map.copyOf(protocolCounts);
    }

    public Map<String, AtomicLong> getTopBlockedSources() {
        return Map.copyOf(topBlockedSources);
    }

    /**
     * Reset all statistics.
     */
    public void reset() {
        totalPackets.set(0);
        allowedPackets.set(0);
        deniedPackets.set(0);
        protocolCounts.clear();
        topBlockedSources.clear();
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append("=== Firewall Statistics ===\n");
        sb.append(String.format("Total Packets:   %d%n", totalPackets.get()));
        sb.append(String.format("Allowed:         %d%n", allowedPackets.get()));
        sb.append(String.format("Denied:          %d%n", deniedPackets.get()));

        if (!protocolCounts.isEmpty()) {
            sb.append("\nProtocol Breakdown:\n");
            protocolCounts.forEach((protocol, count) ->
                    sb.append(String.format("  %-10s %d%n", protocol, count.get())));
        }

        if (!topBlockedSources.isEmpty()) {
            sb.append("\nTop Blocked Sources:\n");
            topBlockedSources.entrySet().stream()
                    .sorted((a, b) -> Long.compare(b.getValue().get(), a.getValue().get()))
                    .limit(10)
                    .forEach(entry ->
                            sb.append(String.format("  %-20s %d%n", entry.getKey(), entry.getValue().get())));
        }

        return sb.toString();
    }
}

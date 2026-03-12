package com.firewall.logging;

import com.firewall.model.Action;
import com.firewall.model.FirewallRule;
import com.firewall.model.Packet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Handles logging of firewall events, packet decisions, and audit trails.
 */
public class FirewallLogger {

    private static final Logger logger = LoggerFactory.getLogger(FirewallLogger.class);
    private static final DateTimeFormatter FORMATTER = DateTimeFormatter
            .ofPattern("yyyy-MM-dd HH:mm:ss.SSS")
            .withZone(ZoneId.systemDefault());

    private final CopyOnWriteArrayList<LogEntry> auditLog;
    private final int maxLogEntries;

    public FirewallLogger() {
        this(10000);
    }

    public FirewallLogger(int maxLogEntries) {
        this.auditLog = new CopyOnWriteArrayList<>();
        this.maxLogEntries = maxLogEntries;
    }

    /**
     * Log a packet evaluation decision.
     */
    public void logPacketDecision(Packet packet, Action action, FirewallRule matchedRule) {
        String ruleInfo = matchedRule != null
                ? String.format("Rule[%s:%s]", matchedRule.getId().substring(0, 8), matchedRule.getName())
                : "DEFAULT_POLICY";

        String message = String.format("%s %s %s:%d -> %s:%d [%s] by %s",
                action,
                packet.getProtocol(),
                packet.getSourceIp(), packet.getSourcePort(),
                packet.getDestinationIp(), packet.getDestinationPort(),
                packet.getDirection(),
                ruleInfo);

        if (action == Action.DENY) {
            logger.warn("DENIED: {}", message);
        } else {
            logger.info("ALLOWED: {}", message);
        }

        addAuditEntry(new LogEntry(Instant.now(), action, message, packet, matchedRule));
    }

    /**
     * Log an informational message.
     */
    public void logInfo(String message) {
        logger.info(message);
        addAuditEntry(new LogEntry(Instant.now(), null, message, null, null));
    }

    /**
     * Log a warning message.
     */
    public void logWarning(String message) {
        logger.warn(message);
        addAuditEntry(new LogEntry(Instant.now(), null, "WARN: " + message, null, null));
    }

    /**
     * Log an error message.
     */
    public void logError(String message, Throwable throwable) {
        logger.error(message, throwable);
        addAuditEntry(new LogEntry(Instant.now(), null, "ERROR: " + message, null, null));
    }

    /**
     * Get the audit log entries.
     */
    public List<LogEntry> getAuditLog() {
        return Collections.unmodifiableList(new ArrayList<>(auditLog));
    }

    /**
     * Get recent log entries.
     *
     * @param count the number of entries to retrieve
     * @return the most recent entries
     */
    public List<LogEntry> getRecentLogs(int count) {
        int size = auditLog.size();
        if (count >= size) {
            return getAuditLog();
        }
        return Collections.unmodifiableList(
                new ArrayList<>(auditLog.subList(size - count, size)));
    }

    /**
     * Clear all audit log entries.
     */
    public void clearAuditLog() {
        auditLog.clear();
    }

    /**
     * Get the total number of log entries.
     */
    public int getLogCount() {
        return auditLog.size();
    }

    private void addAuditEntry(LogEntry entry) {
        auditLog.add(entry);
        // Trim if exceeding max
        while (auditLog.size() > maxLogEntries) {
            auditLog.remove(0);
        }
    }

    /**
     * Represents a single log entry in the audit trail.
     */
    public record LogEntry(
            Instant timestamp,
            Action action,
            String message,
            Packet packet,
            FirewallRule matchedRule
    ) {
        @Override
        public String toString() {
            return String.format("[%s] %s",
                    FORMATTER.format(timestamp), message);
        }
    }
}

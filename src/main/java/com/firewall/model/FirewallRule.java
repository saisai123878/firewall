package com.firewall.model;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Represents a single firewall rule that defines how to handle network traffic
 * matching specific criteria.
 */
public class FirewallRule {

    private final String id;
    private final String name;
    private final String sourceIp;
    private final String destinationIp;
    private final int sourcePort;
    private final int destinationPort;
    private final Protocol protocol;
    private final Action action;
    private final Direction direction;
    private final int priority;
    private final boolean enabled;
    private final Instant createdAt;
    private final String description;

    private FirewallRule(Builder builder) {
        this.id = builder.id != null ? builder.id : UUID.randomUUID().toString();
        this.name = builder.name;
        this.sourceIp = builder.sourceIp;
        this.destinationIp = builder.destinationIp;
        this.sourcePort = builder.sourcePort;
        this.destinationPort = builder.destinationPort;
        this.protocol = builder.protocol;
        this.action = builder.action;
        this.direction = builder.direction;
        this.priority = builder.priority;
        this.enabled = builder.enabled;
        this.createdAt = builder.createdAt != null ? builder.createdAt : Instant.now();
        this.description = builder.description;
    }

    public String getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public String getDestinationIp() {
        return destinationIp;
    }

    public int getSourcePort() {
        return sourcePort;
    }

    public int getDestinationPort() {
        return destinationPort;
    }

    public Protocol getProtocol() {
        return protocol;
    }

    public Action getAction() {
        return action;
    }

    public Direction getDirection() {
        return direction;
    }

    public int getPriority() {
        return priority;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public String getDescription() {
        return description;
    }

    /**
     * Check if this rule matches the given packet parameters.
     *
     * @param packet the packet to evaluate
     * @return true if the rule matches the packet
     */
    public boolean matches(Packet packet) {
        if (!enabled) {
            return false;
        }

        if (direction != Direction.BOTH && direction != packet.getDirection()) {
            return false;
        }

        if (protocol != Protocol.ANY && protocol != packet.getProtocol()) {
            return false;
        }

        if (sourceIp != null && !sourceIp.equals("*") && !matchesIp(sourceIp, packet.getSourceIp())) {
            return false;
        }

        if (destinationIp != null && !destinationIp.equals("*") && !matchesIp(destinationIp, packet.getDestinationIp())) {
            return false;
        }

        if (sourcePort > 0 && sourcePort != packet.getSourcePort()) {
            return false;
        }

        if (destinationPort > 0 && destinationPort != packet.getDestinationPort()) {
            return false;
        }

        return true;
    }

    /**
     * Match an IP address against a rule IP pattern, supporting CIDR notation.
     */
    private boolean matchesIp(String ruleIp, String packetIp) {
        if (ruleIp.contains("/")) {
            return matchesCidr(ruleIp, packetIp);
        }
        return ruleIp.equals(packetIp);
    }

    /**
     * Match an IP address against a CIDR range.
     */
    private boolean matchesCidr(String cidr, String ip) {
        try {
            String[] cidrParts = cidr.split("/");
            String cidrIp = cidrParts[0];
            int prefixLength = Integer.parseInt(cidrParts[1]);

            long cidrLong = ipToLong(cidrIp);
            long ipLong = ipToLong(ip);

            long mask = -(1L << (32 - prefixLength));
            return (cidrLong & mask) == (ipLong & mask);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Convert an IPv4 address string to a long value.
     */
    private long ipToLong(String ip) {
        String[] octets = ip.split("\\.");
        long result = 0;
        for (int i = 0; i < 4; i++) {
            result = (result << 8) | Integer.parseInt(octets[i]);
        }
        return result;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        FirewallRule that = (FirewallRule) o;
        return Objects.equals(id, that.id);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id);
    }

    @Override
    public String toString() {
        return String.format("Rule[%s] %s: %s %s %s:%d -> %s:%d (%s) priority=%d enabled=%b",
                id.substring(0, 8), name, action, protocol,
                sourceIp != null ? sourceIp : "*", sourcePort,
                destinationIp != null ? destinationIp : "*", destinationPort,
                direction, priority, enabled);
    }

    public static Builder builder() {
        return new Builder();
    }

    public static class Builder {
        private String id;
        private String name = "Unnamed Rule";
        private String sourceIp = "*";
        private String destinationIp = "*";
        private int sourcePort = 0;
        private int destinationPort = 0;
        private Protocol protocol = Protocol.ANY;
        private Action action = Action.DENY;
        private Direction direction = Direction.BOTH;
        private int priority = 100;
        private boolean enabled = true;
        private Instant createdAt;
        private String description = "";

        public Builder id(String id) {
            this.id = id;
            return this;
        }

        public Builder name(String name) {
            this.name = name;
            return this;
        }

        public Builder sourceIp(String sourceIp) {
            this.sourceIp = sourceIp;
            return this;
        }

        public Builder destinationIp(String destinationIp) {
            this.destinationIp = destinationIp;
            return this;
        }

        public Builder sourcePort(int sourcePort) {
            this.sourcePort = sourcePort;
            return this;
        }

        public Builder destinationPort(int destinationPort) {
            this.destinationPort = destinationPort;
            return this;
        }

        public Builder protocol(Protocol protocol) {
            this.protocol = protocol;
            return this;
        }

        public Builder action(Action action) {
            this.action = action;
            return this;
        }

        public Builder direction(Direction direction) {
            this.direction = direction;
            return this;
        }

        public Builder priority(int priority) {
            this.priority = priority;
            return this;
        }

        public Builder enabled(boolean enabled) {
            this.enabled = enabled;
            return this;
        }

        public Builder createdAt(Instant createdAt) {
            this.createdAt = createdAt;
            return this;
        }

        public Builder description(String description) {
            this.description = description;
            return this;
        }

        public FirewallRule build() {
            return new FirewallRule(this);
        }
    }
}

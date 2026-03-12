package com.firewall.model;

import java.time.Instant;

/**
 * Represents a network packet to be evaluated by firewall rules.
 */
public class Packet {

    private final String sourceIp;
    private final String destinationIp;
    private final int sourcePort;
    private final int destinationPort;
    private final Protocol protocol;
    private final Direction direction;
    private final int size;
    private final Instant timestamp;

    private Packet(Builder builder) {
        this.sourceIp = builder.sourceIp;
        this.destinationIp = builder.destinationIp;
        this.sourcePort = builder.sourcePort;
        this.destinationPort = builder.destinationPort;
        this.protocol = builder.protocol;
        this.direction = builder.direction;
        this.size = builder.size;
        this.timestamp = builder.timestamp != null ? builder.timestamp : Instant.now();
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

    public Direction getDirection() {
        return direction;
    }

    public int getSize() {
        return size;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    @Override
    public String toString() {
        return String.format("Packet[%s %s:%d -> %s:%d %s %dB]",
                protocol, sourceIp, sourcePort, destinationIp, destinationPort, direction, size);
    }

    public static Builder builder() {
        return new Builder();
    }

    public static class Builder {
        private String sourceIp = "0.0.0.0";
        private String destinationIp = "0.0.0.0";
        private int sourcePort = 0;
        private int destinationPort = 0;
        private Protocol protocol = Protocol.TCP;
        private Direction direction = Direction.INBOUND;
        private int size = 0;
        private Instant timestamp;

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

        public Builder direction(Direction direction) {
            this.direction = direction;
            return this;
        }

        public Builder size(int size) {
            this.size = size;
            return this;
        }

        public Builder timestamp(Instant timestamp) {
            this.timestamp = timestamp;
            return this;
        }

        public Packet build() {
            return new Packet(this);
        }
    }
}

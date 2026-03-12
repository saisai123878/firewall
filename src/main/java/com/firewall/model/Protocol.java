package com.firewall.model;

/**
 * Supported network protocols for firewall rules.
 */
public enum Protocol {
    TCP,
    UDP,
    ICMP,
    ANY;

    /**
     * Parse a protocol from a string, case-insensitive.
     *
     * @param value the string representation
     * @return the matching Protocol
     * @throws IllegalArgumentException if no match is found
     */
    public static Protocol fromString(String value) {
        if (value == null || value.isBlank()) {
            return ANY;
        }
        return Protocol.valueOf(value.trim().toUpperCase());
    }
}

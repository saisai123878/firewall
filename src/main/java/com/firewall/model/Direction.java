package com.firewall.model;

/**
 * Direction of network traffic for firewall rules.
 */
public enum Direction {
    INBOUND,
    OUTBOUND,
    BOTH;

    /**
     * Parse a direction from a string, case-insensitive.
     *
     * @param value the string representation
     * @return the matching Direction
     * @throws IllegalArgumentException if no match is found
     */
    public static Direction fromString(String value) {
        if (value == null || value.isBlank()) {
            return BOTH;
        }
        return Direction.valueOf(value.trim().toUpperCase());
    }
}

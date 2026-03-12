package com.firewall.model;

/**
 * Action to take when a firewall rule matches.
 */
public enum Action {
    ALLOW,
    DENY;

    /**
     * Parse an action from a string, case-insensitive.
     *
     * @param value the string representation
     * @return the matching Action
     * @throws IllegalArgumentException if no match is found
     */
    public static Action fromString(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Action cannot be null or blank");
        }
        return Action.valueOf(value.trim().toUpperCase());
    }
}

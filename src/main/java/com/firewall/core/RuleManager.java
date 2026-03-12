package com.firewall.core;

import com.firewall.model.Action;
import com.firewall.model.Direction;
import com.firewall.model.FirewallRule;
import com.firewall.model.Protocol;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

/**
 * Manages firewall rules including CRUD operations and querying.
 */
public class RuleManager {

    private final CopyOnWriteArrayList<FirewallRule> rules;

    public RuleManager() {
        this.rules = new CopyOnWriteArrayList<>();
    }

    /**
     * Add a new firewall rule.
     *
     * @param rule the rule to add
     */
    public void addRule(FirewallRule rule) {
        rules.add(rule);
    }

    /**
     * Remove a rule by its ID.
     *
     * @param ruleId the ID of the rule to remove
     * @return true if the rule was found and removed
     */
    public boolean removeRule(String ruleId) {
        return rules.removeIf(rule -> rule.getId().equals(ruleId));
    }

    /**
     * Get a rule by its ID.
     *
     * @param ruleId the ID of the rule
     * @return an Optional containing the rule if found
     */
    public Optional<FirewallRule> getRule(String ruleId) {
        return rules.stream()
                .filter(rule -> rule.getId().equals(ruleId))
                .findFirst();
    }

    /**
     * Get all rules.
     *
     * @return an unmodifiable list of all rules
     */
    public List<FirewallRule> getAllRules() {
        return Collections.unmodifiableList(new ArrayList<>(rules));
    }

    /**
     * Get only enabled/active rules.
     *
     * @return list of active rules
     */
    public List<FirewallRule> getActiveRules() {
        return rules.stream()
                .filter(FirewallRule::isEnabled)
                .collect(Collectors.toList());
    }

    /**
     * Get rules filtered by protocol.
     *
     * @param protocol the protocol to filter by
     * @return list of matching rules
     */
    public List<FirewallRule> getRulesByProtocol(Protocol protocol) {
        return rules.stream()
                .filter(rule -> rule.getProtocol() == protocol)
                .collect(Collectors.toList());
    }

    /**
     * Get rules filtered by action.
     *
     * @param action the action to filter by
     * @return list of matching rules
     */
    public List<FirewallRule> getRulesByAction(Action action) {
        return rules.stream()
                .filter(rule -> rule.getAction() == action)
                .collect(Collectors.toList());
    }

    /**
     * Get rules filtered by direction.
     *
     * @param direction the direction to filter by
     * @return list of matching rules
     */
    public List<FirewallRule> getRulesByDirection(Direction direction) {
        return rules.stream()
                .filter(rule -> rule.getDirection() == direction)
                .collect(Collectors.toList());
    }

    /**
     * Get the total number of rules.
     */
    public int getRuleCount() {
        return rules.size();
    }

    /**
     * Remove all rules.
     */
    public void clearAllRules() {
        rules.clear();
    }

    /**
     * Replace all existing rules with a new list.
     *
     * @param newRules the new rules to set
     */
    public void setRules(List<FirewallRule> newRules) {
        rules.clear();
        rules.addAll(newRules);
    }
}

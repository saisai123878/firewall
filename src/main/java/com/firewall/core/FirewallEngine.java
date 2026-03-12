package com.firewall.core;

import com.firewall.logging.FirewallLogger;
import com.firewall.model.Action;
import com.firewall.model.FirewallRule;
import com.firewall.model.Packet;

import java.util.Comparator;
import java.util.List;
import java.util.Optional;

/**
 * Core firewall engine that evaluates packets against rules and determines
 * whether to allow or deny traffic.
 */
public class FirewallEngine {

    private final RuleManager ruleManager;
    private final FirewallLogger firewallLogger;
    private Action defaultAction;
    private volatile boolean active;

    public FirewallEngine(RuleManager ruleManager, FirewallLogger firewallLogger) {
        this.ruleManager = ruleManager;
        this.firewallLogger = firewallLogger;
        this.defaultAction = Action.DENY;
        this.active = false;
    }

    /**
     * Start the firewall engine.
     */
    public void start() {
        active = true;
        firewallLogger.logInfo("Firewall engine started. Default action: " + defaultAction);
    }

    /**
     * Stop the firewall engine.
     */
    public void stop() {
        active = false;
        firewallLogger.logInfo("Firewall engine stopped.");
    }

    /**
     * Check if the firewall engine is active.
     */
    public boolean isActive() {
        return active;
    }

    /**
     * Set the default action when no rule matches.
     */
    public void setDefaultAction(Action action) {
        this.defaultAction = action;
        firewallLogger.logInfo("Default action set to: " + action);
    }

    /**
     * Get the default action.
     */
    public Action getDefaultAction() {
        return defaultAction;
    }

    /**
     * Evaluate a packet against all active firewall rules.
     * Rules are evaluated in priority order (lower number = higher priority).
     * The first matching rule determines the action.
     *
     * @param packet the packet to evaluate
     * @return the action to take (ALLOW or DENY)
     */
    public Action evaluate(Packet packet) {
        if (!active) {
            firewallLogger.logWarning("Firewall is not active. Packet passed through without evaluation.");
            return Action.ALLOW;
        }

        List<FirewallRule> rules = ruleManager.getActiveRules();

        Optional<FirewallRule> matchingRule = rules.stream()
                .sorted(Comparator.comparingInt(FirewallRule::getPriority))
                .filter(rule -> rule.matches(packet))
                .findFirst();

        if (matchingRule.isPresent()) {
            FirewallRule rule = matchingRule.get();
            firewallLogger.logPacketDecision(packet, rule.getAction(), rule);
            return rule.getAction();
        }

        firewallLogger.logPacketDecision(packet, defaultAction, null);
        return defaultAction;
    }

    /**
     * Process a packet: evaluate it and return the result.
     *
     * @param packet the packet to process
     * @return true if the packet is allowed, false if denied
     */
    public boolean processPacket(Packet packet) {
        Action action = evaluate(packet);
        return action == Action.ALLOW;
    }

    /**
     * Get the rule manager.
     */
    public RuleManager getRuleManager() {
        return ruleManager;
    }
}

package com.firewall.core;

import com.firewall.model.Action;
import com.firewall.model.Direction;
import com.firewall.model.FirewallRule;
import com.firewall.model.Protocol;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class RuleManagerTest {

    private RuleManager ruleManager;

    @BeforeEach
    void setUp() {
        ruleManager = new RuleManager();
    }

    @Test
    void testAddAndGetRule() {
        FirewallRule rule = FirewallRule.builder()
                .name("TestRule")
                .action(Action.ALLOW)
                .build();

        ruleManager.addRule(rule);

        assertEquals(1, ruleManager.getRuleCount());
        assertTrue(ruleManager.getRule(rule.getId()).isPresent());
        assertEquals("TestRule", ruleManager.getRule(rule.getId()).get().getName());
    }

    @Test
    void testRemoveRule() {
        FirewallRule rule = FirewallRule.builder()
                .name("TestRule")
                .action(Action.ALLOW)
                .build();

        ruleManager.addRule(rule);
        assertTrue(ruleManager.removeRule(rule.getId()));
        assertEquals(0, ruleManager.getRuleCount());
    }

    @Test
    void testRemoveNonexistentRule() {
        assertFalse(ruleManager.removeRule("nonexistent-id"));
    }

    @Test
    void testGetActiveRules() {
        FirewallRule enabledRule = FirewallRule.builder()
                .name("Enabled")
                .action(Action.ALLOW)
                .enabled(true)
                .build();

        FirewallRule disabledRule = FirewallRule.builder()
                .name("Disabled")
                .action(Action.DENY)
                .enabled(false)
                .build();

        ruleManager.addRule(enabledRule);
        ruleManager.addRule(disabledRule);

        List<FirewallRule> activeRules = ruleManager.getActiveRules();
        assertEquals(1, activeRules.size());
        assertEquals("Enabled", activeRules.get(0).getName());
    }

    @Test
    void testGetRulesByProtocol() {
        ruleManager.addRule(FirewallRule.builder().name("TCP").protocol(Protocol.TCP).build());
        ruleManager.addRule(FirewallRule.builder().name("UDP").protocol(Protocol.UDP).build());
        ruleManager.addRule(FirewallRule.builder().name("TCP2").protocol(Protocol.TCP).build());

        List<FirewallRule> tcpRules = ruleManager.getRulesByProtocol(Protocol.TCP);
        assertEquals(2, tcpRules.size());
    }

    @Test
    void testGetRulesByAction() {
        ruleManager.addRule(FirewallRule.builder().name("Allow1").action(Action.ALLOW).build());
        ruleManager.addRule(FirewallRule.builder().name("Deny1").action(Action.DENY).build());
        ruleManager.addRule(FirewallRule.builder().name("Allow2").action(Action.ALLOW).build());

        List<FirewallRule> allowRules = ruleManager.getRulesByAction(Action.ALLOW);
        assertEquals(2, allowRules.size());
    }

    @Test
    void testGetRulesByDirection() {
        ruleManager.addRule(FirewallRule.builder().name("In").direction(Direction.INBOUND).build());
        ruleManager.addRule(FirewallRule.builder().name("Out").direction(Direction.OUTBOUND).build());
        ruleManager.addRule(FirewallRule.builder().name("In2").direction(Direction.INBOUND).build());

        List<FirewallRule> inboundRules = ruleManager.getRulesByDirection(Direction.INBOUND);
        assertEquals(2, inboundRules.size());
    }

    @Test
    void testClearAllRules() {
        ruleManager.addRule(FirewallRule.builder().name("Rule1").build());
        ruleManager.addRule(FirewallRule.builder().name("Rule2").build());

        ruleManager.clearAllRules();
        assertEquals(0, ruleManager.getRuleCount());
    }

    @Test
    void testSetRules() {
        List<FirewallRule> newRules = List.of(
                FirewallRule.builder().name("New1").build(),
                FirewallRule.builder().name("New2").build()
        );

        ruleManager.addRule(FirewallRule.builder().name("Old").build());
        ruleManager.setRules(newRules);

        assertEquals(2, ruleManager.getRuleCount());
    }

    @Test
    void testGetAllRulesReturnsUnmodifiableList() {
        ruleManager.addRule(FirewallRule.builder().name("Rule1").build());

        List<FirewallRule> rules = ruleManager.getAllRules();
        assertThrows(UnsupportedOperationException.class, () ->
                rules.add(FirewallRule.builder().name("Rule2").build()));
    }
}

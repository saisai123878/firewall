package com.firewall.service;

import com.firewall.model.Action;
import com.firewall.model.Direction;
import com.firewall.model.FirewallRule;
import com.firewall.model.Protocol;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class RuleSerializerTest {

    private RuleSerializer serializer;

    @BeforeEach
    void setUp() {
        serializer = new RuleSerializer();
    }

    @Test
    void testSerializeAndDeserialize() {
        FirewallRule rule = FirewallRule.builder()
                .name("TestRule")
                .action(Action.ALLOW)
                .protocol(Protocol.TCP)
                .sourceIp("10.0.0.1")
                .destinationIp("192.168.1.1")
                .sourcePort(12345)
                .destinationPort(80)
                .direction(Direction.INBOUND)
                .priority(10)
                .description("Test rule for serialization")
                .build();

        String json = serializer.serialize(List.of(rule));
        List<FirewallRule> deserialized = serializer.deserialize(json);

        assertEquals(1, deserialized.size());
        FirewallRule result = deserialized.get(0);
        assertEquals(rule.getId(), result.getId());
        assertEquals(rule.getName(), result.getName());
        assertEquals(rule.getAction(), result.getAction());
        assertEquals(rule.getProtocol(), result.getProtocol());
        assertEquals(rule.getSourceIp(), result.getSourceIp());
        assertEquals(rule.getDestinationIp(), result.getDestinationIp());
        assertEquals(rule.getSourcePort(), result.getSourcePort());
        assertEquals(rule.getDestinationPort(), result.getDestinationPort());
        assertEquals(rule.getDirection(), result.getDirection());
        assertEquals(rule.getPriority(), result.getPriority());
    }

    @Test
    void testSaveAndLoadFromFile(@TempDir Path tempDir) throws IOException {
        Path filePath = tempDir.resolve("rules.json");

        FirewallRule rule1 = FirewallRule.builder()
                .name("Rule1")
                .action(Action.ALLOW)
                .protocol(Protocol.TCP)
                .destinationPort(80)
                .priority(10)
                .build();

        FirewallRule rule2 = FirewallRule.builder()
                .name("Rule2")
                .action(Action.DENY)
                .protocol(Protocol.UDP)
                .sourceIp("10.0.0.0/8")
                .priority(20)
                .build();

        serializer.saveToFile(List.of(rule1, rule2), filePath);
        List<FirewallRule> loaded = serializer.loadFromFile(filePath);

        assertEquals(2, loaded.size());
        assertEquals("Rule1", loaded.get(0).getName());
        assertEquals("Rule2", loaded.get(1).getName());
    }

    @Test
    void testLoadFromNonexistentFile(@TempDir Path tempDir) throws IOException {
        Path filePath = tempDir.resolve("nonexistent.json");
        List<FirewallRule> loaded = serializer.loadFromFile(filePath);
        assertTrue(loaded.isEmpty());
    }

    @Test
    void testSerializeEmptyList() {
        String json = serializer.serialize(List.of());
        List<FirewallRule> deserialized = serializer.deserialize(json);
        assertTrue(deserialized.isEmpty());
    }

    @Test
    void testMultipleRulesSerialization() {
        List<FirewallRule> rules = List.of(
                FirewallRule.builder().name("Rule1").action(Action.ALLOW).priority(1).build(),
                FirewallRule.builder().name("Rule2").action(Action.DENY).priority(2).build(),
                FirewallRule.builder().name("Rule3").action(Action.ALLOW).priority(3).build()
        );

        String json = serializer.serialize(rules);
        List<FirewallRule> deserialized = serializer.deserialize(json);

        assertEquals(3, deserialized.size());
        for (int i = 0; i < rules.size(); i++) {
            assertEquals(rules.get(i).getId(), deserialized.get(i).getId());
            assertEquals(rules.get(i).getName(), deserialized.get(i).getName());
        }
    }
}

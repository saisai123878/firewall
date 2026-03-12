package com.firewall.core;

import com.firewall.logging.FirewallLogger;
import com.firewall.model.Action;
import com.firewall.model.Direction;
import com.firewall.model.FirewallRule;
import com.firewall.model.Packet;
import com.firewall.model.Protocol;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class FirewallEngineTest {

    private RuleManager ruleManager;
    private FirewallLogger logger;
    private FirewallEngine engine;

    @BeforeEach
    void setUp() {
        ruleManager = new RuleManager();
        logger = new FirewallLogger();
        engine = new FirewallEngine(ruleManager, logger);
    }

    @Test
    void testDefaultDenyWhenActive() {
        engine.start();

        Packet packet = Packet.builder()
                .sourceIp("10.0.0.1")
                .destinationIp("192.168.1.1")
                .sourcePort(12345)
                .destinationPort(80)
                .protocol(Protocol.TCP)
                .direction(Direction.INBOUND)
                .build();

        Action result = engine.evaluate(packet);
        assertEquals(Action.DENY, result);
    }

    @Test
    void testAllowWhenInactive() {
        Packet packet = Packet.builder()
                .sourceIp("10.0.0.1")
                .destinationIp("192.168.1.1")
                .protocol(Protocol.TCP)
                .build();

        Action result = engine.evaluate(packet);
        assertEquals(Action.ALLOW, result);
    }

    @Test
    void testMatchingAllowRule() {
        engine.start();

        FirewallRule rule = FirewallRule.builder()
                .name("AllowHTTP")
                .action(Action.ALLOW)
                .protocol(Protocol.TCP)
                .destinationPort(80)
                .direction(Direction.INBOUND)
                .priority(10)
                .build();
        ruleManager.addRule(rule);

        Packet packet = Packet.builder()
                .sourceIp("10.0.0.1")
                .destinationIp("192.168.1.1")
                .sourcePort(54321)
                .destinationPort(80)
                .protocol(Protocol.TCP)
                .direction(Direction.INBOUND)
                .build();

        Action result = engine.evaluate(packet);
        assertEquals(Action.ALLOW, result);
    }

    @Test
    void testMatchingDenyRule() {
        engine.start();
        engine.setDefaultAction(Action.ALLOW);

        FirewallRule rule = FirewallRule.builder()
                .name("BlockSSH")
                .action(Action.DENY)
                .protocol(Protocol.TCP)
                .destinationPort(22)
                .direction(Direction.INBOUND)
                .priority(10)
                .build();
        ruleManager.addRule(rule);

        Packet packet = Packet.builder()
                .sourceIp("10.0.0.1")
                .destinationIp("192.168.1.1")
                .sourcePort(54321)
                .destinationPort(22)
                .protocol(Protocol.TCP)
                .direction(Direction.INBOUND)
                .build();

        Action result = engine.evaluate(packet);
        assertEquals(Action.DENY, result);
    }

    @Test
    void testPriorityOrdering() {
        engine.start();

        FirewallRule denyAll = FirewallRule.builder()
                .name("DenyAll")
                .action(Action.DENY)
                .protocol(Protocol.ANY)
                .priority(100)
                .build();

        FirewallRule allowHttp = FirewallRule.builder()
                .name("AllowHTTP")
                .action(Action.ALLOW)
                .protocol(Protocol.TCP)
                .destinationPort(80)
                .priority(10)
                .build();

        ruleManager.addRule(denyAll);
        ruleManager.addRule(allowHttp);

        Packet httpPacket = Packet.builder()
                .sourceIp("10.0.0.1")
                .destinationIp("192.168.1.1")
                .destinationPort(80)
                .protocol(Protocol.TCP)
                .direction(Direction.INBOUND)
                .build();

        // AllowHTTP (priority 10) should match before DenyAll (priority 100)
        assertEquals(Action.ALLOW, engine.evaluate(httpPacket));
    }

    @Test
    void testCidrMatching() {
        engine.start();

        FirewallRule rule = FirewallRule.builder()
                .name("AllowSubnet")
                .action(Action.ALLOW)
                .sourceIp("192.168.1.0/24")
                .protocol(Protocol.ANY)
                .priority(10)
                .build();
        ruleManager.addRule(rule);

        Packet matchingPacket = Packet.builder()
                .sourceIp("192.168.1.50")
                .destinationIp("10.0.0.1")
                .protocol(Protocol.TCP)
                .direction(Direction.OUTBOUND)
                .build();

        Packet nonMatchingPacket = Packet.builder()
                .sourceIp("192.168.2.50")
                .destinationIp("10.0.0.1")
                .protocol(Protocol.TCP)
                .direction(Direction.OUTBOUND)
                .build();

        assertEquals(Action.ALLOW, engine.evaluate(matchingPacket));
        assertEquals(Action.DENY, engine.evaluate(nonMatchingPacket));
    }

    @Test
    void testDisabledRuleIsSkipped() {
        engine.start();

        FirewallRule disabledRule = FirewallRule.builder()
                .name("DisabledAllow")
                .action(Action.ALLOW)
                .protocol(Protocol.ANY)
                .priority(1)
                .enabled(false)
                .build();
        ruleManager.addRule(disabledRule);

        Packet packet = Packet.builder()
                .sourceIp("10.0.0.1")
                .destinationIp("192.168.1.1")
                .protocol(Protocol.TCP)
                .direction(Direction.INBOUND)
                .build();

        // Default deny should apply since rule is disabled
        assertEquals(Action.DENY, engine.evaluate(packet));
    }

    @Test
    void testProcessPacketReturnsBooleanForAllow() {
        engine.start();
        engine.setDefaultAction(Action.ALLOW);

        Packet packet = Packet.builder()
                .sourceIp("10.0.0.1")
                .destinationIp("192.168.1.1")
                .protocol(Protocol.TCP)
                .build();

        assertTrue(engine.processPacket(packet));
    }

    @Test
    void testProcessPacketReturnsBooleanForDeny() {
        engine.start();

        Packet packet = Packet.builder()
                .sourceIp("10.0.0.1")
                .destinationIp("192.168.1.1")
                .protocol(Protocol.TCP)
                .build();

        assertFalse(engine.processPacket(packet));
    }

    @Test
    void testProtocolFiltering() {
        engine.start();
        engine.setDefaultAction(Action.DENY);

        FirewallRule rule = FirewallRule.builder()
                .name("AllowUDP")
                .action(Action.ALLOW)
                .protocol(Protocol.UDP)
                .priority(10)
                .build();
        ruleManager.addRule(rule);

        Packet udpPacket = Packet.builder()
                .sourceIp("10.0.0.1")
                .destinationIp("192.168.1.1")
                .protocol(Protocol.UDP)
                .direction(Direction.INBOUND)
                .build();

        Packet tcpPacket = Packet.builder()
                .sourceIp("10.0.0.1")
                .destinationIp("192.168.1.1")
                .protocol(Protocol.TCP)
                .direction(Direction.INBOUND)
                .build();

        assertEquals(Action.ALLOW, engine.evaluate(udpPacket));
        assertEquals(Action.DENY, engine.evaluate(tcpPacket));
    }
}

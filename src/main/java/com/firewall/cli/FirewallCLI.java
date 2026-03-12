package com.firewall.cli;

import com.firewall.config.FirewallConfig;
import com.firewall.core.FirewallEngine;
import com.firewall.core.RuleManager;
import com.firewall.logging.FirewallLogger;
import com.firewall.model.Action;
import com.firewall.model.Direction;
import com.firewall.model.FirewallRule;
import com.firewall.model.Packet;
import com.firewall.model.Protocol;
import com.firewall.service.FirewallStatistics;
import com.firewall.service.RuleSerializer;

import java.io.IOException;
import java.util.List;
import java.util.Scanner;

/**
 * Command-line interface for interacting with the firewall application.
 */
public class FirewallCLI {

    private final FirewallEngine engine;
    private final RuleManager ruleManager;
    private final FirewallLogger firewallLogger;
    private final FirewallStatistics statistics;
    private final RuleSerializer serializer;
    private final FirewallConfig config;
    private final Scanner scanner;

    public FirewallCLI() {
        this.config = new FirewallConfig();
        this.ruleManager = new RuleManager();
        this.firewallLogger = new FirewallLogger(config.getMaxLogEntries());
        this.engine = new FirewallEngine(ruleManager, firewallLogger);
        this.statistics = new FirewallStatistics();
        this.serializer = new RuleSerializer();
        this.scanner = new Scanner(System.in);
    }

    /**
     * Main entry point.
     */
    public static void main(String[] args) {
        FirewallCLI cli = new FirewallCLI();
        cli.run();
    }

    /**
     * Run the interactive CLI loop.
     */
    public void run() {
        printBanner();
        loadRules();
        engine.start();

        boolean running = true;
        while (running) {
            System.out.print("\nfirewall> ");
            String input = scanner.nextLine().trim();

            if (input.isEmpty()) {
                continue;
            }

            String[] parts = input.split("\\s+", 2);
            String command = parts[0].toLowerCase();
            String arguments = parts.length > 1 ? parts[1] : "";

            try {
                running = executeCommand(command, arguments);
            } catch (Exception e) {
                System.out.println("Error: " + e.getMessage());
            }
        }

        engine.stop();
        saveRules();
        System.out.println("Firewall shut down. Goodbye!");
    }

    private boolean executeCommand(String command, String arguments) {
        switch (command) {
            case "help" -> printHelp();
            case "status" -> printStatus();
            case "add" -> addRule(arguments);
            case "remove" -> removeRule(arguments);
            case "list" -> listRules();
            case "test" -> testPacket(arguments);
            case "stats" -> printStatistics();
            case "logs" -> printLogs(arguments);
            case "default" -> setDefaultAction(arguments);
            case "save" -> saveRules();
            case "load" -> loadRules();
            case "clear" -> clearRules();
            case "start" -> { engine.start(); System.out.println("Firewall started."); }
            case "stop" -> { engine.stop(); System.out.println("Firewall stopped."); }
            case "exit", "quit" -> { return false; }
            default -> System.out.println("Unknown command: " + command + ". Type 'help' for available commands.");
        }
        return true;
    }

    private void printBanner() {
        System.out.println("╔══════════════════════════════════════════╗");
        System.out.println("║         Java Firewall v1.0.0             ║");
        System.out.println("║   Packet Filtering & Rule Management     ║");
        System.out.println("╚══════════════════════════════════════════╝");
        System.out.println();
    }

    private void printHelp() {
        System.out.println("""
                Available Commands:
                  help                          - Show this help message
                  status                        - Show firewall status
                  add <rule-definition>          - Add a new firewall rule
                    Format: add <name> <action> <protocol> <srcIp> <srcPort> <dstIp> <dstPort> <direction> <priority>
                    Example: add BlockSSH DENY TCP * 0 192.168.1.100 22 INBOUND 10
                  remove <rule-id>              - Remove a rule by ID
                  list                          - List all firewall rules
                  test <packet-definition>      - Test a packet against rules
                    Format: test <srcIp> <srcPort> <dstIp> <dstPort> <protocol> <direction>
                    Example: test 10.0.0.1 12345 192.168.1.100 22 TCP INBOUND
                  stats                         - Show firewall statistics
                  logs [count]                  - Show recent log entries
                  default <ALLOW|DENY>          - Set default action
                  save                          - Save rules to file
                  load                          - Load rules from file
                  clear                         - Clear all rules
                  start                         - Start the firewall
                  stop                          - Stop the firewall
                  exit                          - Exit the application
                """);
    }

    private void printStatus() {
        System.out.println("Firewall Status:");
        System.out.println("  Active:         " + engine.isActive());
        System.out.println("  Default Action: " + engine.getDefaultAction());
        System.out.println("  Total Rules:    " + ruleManager.getRuleCount());
        System.out.println("  Active Rules:   " + ruleManager.getActiveRules().size());
        System.out.println("  Config:         " + config);
    }

    private void addRule(String arguments) {
        String[] parts = arguments.split("\\s+");
        if (parts.length < 9) {
            System.out.println("Usage: add <name> <action> <protocol> <srcIp> <srcPort> <dstIp> <dstPort> <direction> <priority>");
            return;
        }

        try {
            FirewallRule rule = FirewallRule.builder()
                    .name(parts[0])
                    .action(Action.fromString(parts[1]))
                    .protocol(Protocol.fromString(parts[2]))
                    .sourceIp(parts[3])
                    .sourcePort(Integer.parseInt(parts[4]))
                    .destinationIp(parts[5])
                    .destinationPort(Integer.parseInt(parts[6]))
                    .direction(Direction.fromString(parts[7]))
                    .priority(Integer.parseInt(parts[8]))
                    .build();

            ruleManager.addRule(rule);
            System.out.println("Rule added: " + rule);
        } catch (Exception e) {
            System.out.println("Error adding rule: " + e.getMessage());
        }
    }

    private void removeRule(String ruleId) {
        if (ruleId.isBlank()) {
            System.out.println("Usage: remove <rule-id>");
            return;
        }
        if (ruleManager.removeRule(ruleId.trim())) {
            System.out.println("Rule removed: " + ruleId);
        } else {
            System.out.println("Rule not found: " + ruleId);
        }
    }

    private void listRules() {
        List<FirewallRule> rules = ruleManager.getAllRules();
        if (rules.isEmpty()) {
            System.out.println("No rules configured.");
            return;
        }
        System.out.println("Firewall Rules (" + rules.size() + " total):");
        System.out.println("-".repeat(100));
        for (FirewallRule rule : rules) {
            System.out.println("  " + rule);
        }
        System.out.println("-".repeat(100));
    }

    private void testPacket(String arguments) {
        String[] parts = arguments.split("\\s+");
        if (parts.length < 6) {
            System.out.println("Usage: test <srcIp> <srcPort> <dstIp> <dstPort> <protocol> <direction>");
            return;
        }

        try {
            Packet packet = Packet.builder()
                    .sourceIp(parts[0])
                    .sourcePort(Integer.parseInt(parts[1]))
                    .destinationIp(parts[2])
                    .destinationPort(Integer.parseInt(parts[3]))
                    .protocol(Protocol.fromString(parts[4]))
                    .direction(Direction.fromString(parts[5]))
                    .build();

            Action result = engine.evaluate(packet);
            statistics.recordPacket(result, packet.getProtocol(), packet.getSourceIp());

            System.out.println("Packet: " + packet);
            System.out.println("Result: " + result);
        } catch (Exception e) {
            System.out.println("Error testing packet: " + e.getMessage());
        }
    }

    private void printStatistics() {
        System.out.println(statistics);
    }

    private void printLogs(String arguments) {
        int count = 20;
        if (!arguments.isBlank()) {
            try {
                count = Integer.parseInt(arguments.trim());
            } catch (NumberFormatException e) {
                System.out.println("Invalid count. Showing last 20 entries.");
            }
        }

        var logs = firewallLogger.getRecentLogs(count);
        if (logs.isEmpty()) {
            System.out.println("No log entries.");
            return;
        }
        System.out.println("Recent Logs (" + logs.size() + " entries):");
        logs.forEach(entry -> System.out.println("  " + entry));
    }

    private void setDefaultAction(String arguments) {
        if (arguments.isBlank()) {
            System.out.println("Usage: default <ALLOW|DENY>");
            return;
        }
        try {
            Action action = Action.fromString(arguments.trim());
            engine.setDefaultAction(action);
            System.out.println("Default action set to: " + action);
        } catch (Exception e) {
            System.out.println("Invalid action. Use ALLOW or DENY.");
        }
    }

    private void saveRules() {
        try {
            serializer.saveToFile(ruleManager.getAllRules(), config.getRulesFilePath());
            System.out.println("Rules saved to: " + config.getRulesFilePath());
        } catch (IOException e) {
            System.out.println("Error saving rules: " + e.getMessage());
        }
    }

    private void loadRules() {
        try {
            List<FirewallRule> rules = serializer.loadFromFile(config.getRulesFilePath());
            ruleManager.setRules(rules);
            System.out.println("Loaded " + rules.size() + " rules from: " + config.getRulesFilePath());
        } catch (IOException e) {
            System.out.println("No existing rules file found. Starting with empty ruleset.");
        }
    }

    private void clearRules() {
        ruleManager.clearAllRules();
        System.out.println("All rules cleared.");
    }
}

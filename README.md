# Java Firewall

A Java-based firewall application with packet filtering, rule management, and logging capabilities.

## Features

- **Packet Filtering**: Evaluate network packets against configurable firewall rules
- **Rule Management**: Add, remove, and manage firewall rules with support for:
  - IP address filtering (exact match and CIDR notation)
  - Port-based filtering (source and destination)
  - Protocol filtering (TCP, UDP, ICMP)
  - Direction-based filtering (inbound, outbound, both)
  - Priority-based rule ordering
- **Logging & Audit Trail**: Comprehensive logging of all packet decisions with audit trail
- **Statistics**: Track packet counts, allowed/denied totals, and per-protocol breakdowns
- **Rule Persistence**: Save and load rules to/from JSON files
- **Interactive CLI**: Command-line interface for real-time firewall management

## Requirements

- Java 17 or later
- Maven 3.6+

## Building

```bash
mvn clean package
```

## Running

```bash
java -jar target/java-firewall-1.0.0.jar
```

## CLI Commands

| Command | Description |
|---------|-------------|
| `help` | Show available commands |
| `status` | Show firewall status |
| `add <rule>` | Add a new firewall rule |
| `remove <id>` | Remove a rule by ID |
| `list` | List all firewall rules |
| `test <packet>` | Test a packet against rules |
| `stats` | Show firewall statistics |
| `logs [count]` | Show recent log entries |
| `default <ALLOW\|DENY>` | Set default action |
| `save` | Save rules to file |
| `load` | Load rules from file |
| `start` / `stop` | Start or stop the firewall |
| `exit` | Exit the application |

### Adding Rules

```
add <name> <action> <protocol> <srcIp> <srcPort> <dstIp> <dstPort> <direction> <priority>
```

Example:
```
add BlockSSH DENY TCP * 0 192.168.1.100 22 INBOUND 10
add AllowHTTP ALLOW TCP * 0 * 80 INBOUND 20
add AllowSubnet ALLOW ANY 192.168.1.0/24 0 * 0 BOTH 30
```

### Testing Packets

```
test <srcIp> <srcPort> <dstIp> <dstPort> <protocol> <direction>
```

Example:
```
test 10.0.0.1 12345 192.168.1.100 22 TCP INBOUND
```

## Project Structure

```
src/main/java/com/firewall/
├── cli/            # Command-line interface
├── config/         # Configuration management
├── core/           # Firewall engine and rule manager
├── logging/        # Logging and audit trail
├── model/          # Data models (Rule, Packet, enums)
└── service/        # Serialization and statistics
```

## Running Tests

```bash
mvn test
```

## License

MIT

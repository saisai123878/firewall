package com.firewall.service;

import com.firewall.model.Action;
import com.firewall.model.Direction;
import com.firewall.model.FirewallRule;
import com.firewall.model.Protocol;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Serializes and deserializes firewall rules to/from JSON format.
 */
public class RuleSerializer {

    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    /**
     * Serialize a list of rules to a JSON string.
     */
    public String serialize(List<FirewallRule> rules) {
        JsonArray array = new JsonArray();
        for (FirewallRule rule : rules) {
            array.add(ruleToJson(rule));
        }
        return GSON.toJson(array);
    }

    /**
     * Deserialize rules from a JSON string.
     */
    public List<FirewallRule> deserialize(String json) {
        List<FirewallRule> rules = new ArrayList<>();
        JsonArray array = JsonParser.parseString(json).getAsJsonArray();
        for (JsonElement element : array) {
            rules.add(jsonToRule(element.getAsJsonObject()));
        }
        return rules;
    }

    /**
     * Save rules to a JSON file.
     */
    public void saveToFile(List<FirewallRule> rules, Path filePath) throws IOException {
        String json = serialize(rules);
        Files.createDirectories(filePath.getParent());
        Files.writeString(filePath, json);
    }

    /**
     * Load rules from a JSON file.
     */
    public List<FirewallRule> loadFromFile(Path filePath) throws IOException {
        if (!Files.exists(filePath)) {
            return new ArrayList<>();
        }
        String json = Files.readString(filePath);
        return deserialize(json);
    }

    private JsonObject ruleToJson(FirewallRule rule) {
        JsonObject obj = new JsonObject();
        obj.addProperty("id", rule.getId());
        obj.addProperty("name", rule.getName());
        obj.addProperty("sourceIp", rule.getSourceIp());
        obj.addProperty("destinationIp", rule.getDestinationIp());
        obj.addProperty("sourcePort", rule.getSourcePort());
        obj.addProperty("destinationPort", rule.getDestinationPort());
        obj.addProperty("protocol", rule.getProtocol().name());
        obj.addProperty("action", rule.getAction().name());
        obj.addProperty("direction", rule.getDirection().name());
        obj.addProperty("priority", rule.getPriority());
        obj.addProperty("enabled", rule.isEnabled());
        obj.addProperty("createdAt", rule.getCreatedAt().toString());
        obj.addProperty("description", rule.getDescription());
        return obj;
    }

    private FirewallRule jsonToRule(JsonObject obj) {
        return FirewallRule.builder()
                .id(obj.get("id").getAsString())
                .name(obj.get("name").getAsString())
                .sourceIp(obj.get("sourceIp").getAsString())
                .destinationIp(obj.get("destinationIp").getAsString())
                .sourcePort(obj.get("sourcePort").getAsInt())
                .destinationPort(obj.get("destinationPort").getAsInt())
                .protocol(Protocol.fromString(obj.get("protocol").getAsString()))
                .action(Action.fromString(obj.get("action").getAsString()))
                .direction(Direction.fromString(obj.get("direction").getAsString()))
                .priority(obj.get("priority").getAsInt())
                .enabled(obj.get("enabled").getAsBoolean())
                .createdAt(Instant.parse(obj.get("createdAt").getAsString()))
                .description(obj.get("description").getAsString())
                .build();
    }
}

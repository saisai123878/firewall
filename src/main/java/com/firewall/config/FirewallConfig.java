package com.firewall.config;

import com.firewall.model.Action;

import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Configuration settings for the firewall application.
 */
public class FirewallConfig {

    private Action defaultAction;
    private Path rulesFilePath;
    private boolean loggingEnabled;
    private int maxLogEntries;
    private boolean statisticsEnabled;

    public FirewallConfig() {
        this.defaultAction = Action.DENY;
        this.rulesFilePath = Paths.get(System.getProperty("user.home"), ".firewall", "rules.json");
        this.loggingEnabled = true;
        this.maxLogEntries = 10000;
        this.statisticsEnabled = true;
    }

    public Action getDefaultAction() {
        return defaultAction;
    }

    public void setDefaultAction(Action defaultAction) {
        this.defaultAction = defaultAction;
    }

    public Path getRulesFilePath() {
        return rulesFilePath;
    }

    public void setRulesFilePath(Path rulesFilePath) {
        this.rulesFilePath = rulesFilePath;
    }

    public boolean isLoggingEnabled() {
        return loggingEnabled;
    }

    public void setLoggingEnabled(boolean loggingEnabled) {
        this.loggingEnabled = loggingEnabled;
    }

    public int getMaxLogEntries() {
        return maxLogEntries;
    }

    public void setMaxLogEntries(int maxLogEntries) {
        this.maxLogEntries = maxLogEntries;
    }

    public boolean isStatisticsEnabled() {
        return statisticsEnabled;
    }

    public void setStatisticsEnabled(boolean statisticsEnabled) {
        this.statisticsEnabled = statisticsEnabled;
    }

    @Override
    public String toString() {
        return String.format("FirewallConfig[defaultAction=%s, rulesFile=%s, logging=%b, maxLogs=%d, stats=%b]",
                defaultAction, rulesFilePath, loggingEnabled, maxLogEntries, statisticsEnabled);
    }
}

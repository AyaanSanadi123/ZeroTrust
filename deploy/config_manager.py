import json
import os

CONFIG_PATH = "system_config.json"

# Default Settings
DEFAULT_CONFIG = {
    "ai_threshold": 0.15,      # Sensitivity (Slider)
    "enable_hard_rules": True, # Toggle
    "log_retention_days": 7
}

def get_config():
    if not os.path.exists(CONFIG_PATH):
        return DEFAULT_CONFIG
    try:
        with open(CONFIG_PATH, "r") as f:
            return json.load(f)
    except:
        return DEFAULT_CONFIG

def update_config(new_settings):
    current = get_config()
    current.update(new_settings)
    with open(CONFIG_PATH, "w") as f:
        json.dump(current, f, indent=4)
    return current
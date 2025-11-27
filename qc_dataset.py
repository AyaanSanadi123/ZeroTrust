#!/usr/bin/env python3
import pandas as pd
import numpy as np
import json
import ast
import os

BENIGN = "data/dataset/benign.csv"
MALICIOUS = "data/dataset/malicious.csv"

REQUIRED_COLUMNS = [
    "mac","packets","bytes","avg_pkt_size","tcp","udp","icmp","arp",
    "unique_src_ips","ip_change_count","unique_dest_ips","dest_port_entropy",
    "syn_count","ack_count","flow_count","dns_query_count","dns_unique_domains",
    "ttl_std","label","reasons","extras"
]

NUMERIC_COLUMNS = [
    "packets","bytes","avg_pkt_size","tcp","udp","icmp","arp",
    "unique_src_ips","ip_change_count","unique_dest_ips","dest_port_entropy",
    "syn_count","ack_count","flow_count","dns_query_count","dns_unique_domains",
    "ttl_std"
]

def check_file_exists(path):
    if not os.path.exists(path):
        print(f"❌ ERROR: File missing → {path}")
        return False
    print(f"✔ File found: {path}")
    return True


def check_columns(df, name):
    print(f"\n--- Checking columns for {name} ---")
    missing = set(REQUIRED_COLUMNS) - set(df.columns)
    extra = set(df.columns) - set(REQUIRED_COLUMNS)

    if missing:
        print("❌ Missing columns:", missing)
    else:
        print("✔ All required columns present.")

    if extra:
        print("⚠ Extra columns found:", extra)
    else:
        print("✔ No extra columns.")

    return len(missing) == 0


def check_numeric(df, name):
    print(f"\n--- Numeric sanity check for {name} ---")
    ok = True

    for col in NUMERIC_COLUMNS:
        if df[col].isna().any():
            print(f"❌ NaN detected in {col}")
            ok = False

        if (df[col] < 0).any():
            print(f"❌ Negative values detected in {col}")
            ok = False

    if ok:
        print("✔ All numeric fields are valid.")
    return ok


def check_reasons(df, name):
    print(f"\n--- Checking 'reasons' & 'extras' fields for {name} ---")
    ok = True

    for idx, r in enumerate(df["reasons"]):
        if pd.isna(r) or r == "":
            continue
        # reasons should be a list or string representing list
        try:
            parsed = ast.literal_eval(r)
            if not isinstance(parsed, list):
                print(f"⚠ Row {idx}: reasons is not a list → {type(parsed)}")
        except:
            print(f"⚠ Row {idx}: reasons not parseable")

    for idx, e in enumerate(df["extras"]):
        if pd.isna(e) or e == "":
            continue
        try:
            parsed = ast.literal_eval(e)
        except:
            print(f"⚠ Row {idx}: extras not valid JSON-like")

    print("✔ reasons/extras fields checked.")
    return ok


def show_stats(df, name):
    print(f"\n--- Statistical summary for {name} ---")
    print(df[NUMERIC_COLUMNS].describe())


def compare_distributions(df_b, df_m):
    print("\n--- Comparing benign vs malicious distributions ---")

    for col in NUMERIC_COLUMNS:
        b_mean = df_b[col].mean()
        m_mean = df_m[col].mean()
        diff = abs(m_mean - b_mean)

        print(f"{col:20s}  Benign={b_mean:.2f} | Malicious={m_mean:.2f} | Δ={diff:.2f}")

    print("\n✔ Distribution comparison done.")


def main():
    print("\n=== DATASET QUALITY CHECK ===\n")

    if not (check_file_exists(BENIGN) and check_file_exists(MALICIOUS)):
        return

    df_b = pd.read_csv(BENIGN)
    df_m = pd.read_csv(MALICIOUS)

    print(f"\nBenign rows: {len(df_b)}")
    print(f"Malicious rows: {len(df_m)}")

    # Step-by-step checks
    ok = True
    ok &= check_columns(df_b, "benign")
    ok &= check_columns(df_m, "malicious")

    ok &= check_numeric(df_b, "benign")
    ok &= check_numeric(df_m, "malicious")

    check_reasons(df_b, "benign")
    check_reasons(df_m, "malicious")

    show_stats(df_b, "benign")
    show_stats(df_m, "malicious")

    if len(df_m) > 0:
        compare_distributions(df_b, df_m)

    print("\n=== FINAL RESULT ===")
    if ok:
        print("✔ DATASET PASSED structural quality checks.")
    else:
        print("❌ DATASET FAILED structural checks. Fix required.")

    print("\nQC complete.\n")


if __name__ == "__main__":
    main()

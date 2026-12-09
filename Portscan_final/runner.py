# s2
import os
import shutil
import joblib
import pandas as pd
import numpy as np
import warnings
import subprocess
import time
from pathlib import Path

warnings.filterwarnings("ignore", category=UserWarning, module="sklearn")


def find_wireshark_folder():
    tshark_path = find_tshark_executable()
    if tshark_path:
        return os.path.dirname(os.path.abspath(tshark_path)).replace("\\", "/")
    return None


def find_tshark_executable():
    which_tshark = shutil.which("tshark")
    if which_tshark and os.path.exists(which_tshark):
        return os.path.abspath(which_tshark)

    potential_dirs = [
        os.environ.get("ProgramFiles"),
        os.environ.get("ProgramFiles(x86)"),
        os.environ.get("APPDATA"),
        os.environ.get("SystemDrive", "C:") + "\\Program Files",
        os.environ.get("SystemDrive", "C:") + "\\Program Files (x86)",
    ]

    for pdir in potential_dirs:
        if pdir:
            exe_path = os.path.join(pdir, "Wireshark", "tshark.exe")
            if os.path.exists(exe_path):
                return os.path.abspath(exe_path)

    return None


def get_tshark_interfaces(tshark_bin):
    if not tshark_bin or not os.path.exists(tshark_bin):
        return []

    try:
        res = subprocess.run(
            [tshark_bin, "-D"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        if res.returncode != 0 or not res.stdout:
            return []

        interfaces = []
        for line in res.stdout.splitlines():
            line = line.strip()
            if line:
                interfaces.append(line)
        return interfaces
    except Exception as e:
        print(f"Error querying tshark interfaces: {e}")
        return []


def select_best_interface(interfaces, preferred_name=None):
    if not interfaces:
        return "1"

    parsed_ifaces = []
    for line in interfaces:
        idx = line.split(".")[0].strip() if "." in line else ""
        friendly_name = None
        device_id = None

        if "(" in line and ")" in line:
            friendly_name = line[line.find("(") + 1: line.rfind(")")].strip()

        parts = line.split()
        if len(parts) >= 2:
            device_id = parts[1].strip()

        parsed_ifaces.append({
            "line": line,
            "index": idx,
            "device_id": device_id,
            "friendly": friendly_name
        })

    if preferred_name:
        for item in parsed_ifaces:
            fname = item["friendly"] or ""
            if preferred_name.lower() in fname.lower() or preferred_name.lower() in item["line"].lower():
                return item["friendly"] or item["device_id"] or item["index"]

    for keyword in ["wi-fi", "wlan", "ethernet", "local area connection"]:
        for item in parsed_ifaces:
            line_lower = item["line"].lower()
            if keyword in line_lower and "loopback" not in line_lower:
                return item["friendly"] or item["device_id"] or item["index"]

    for item in parsed_ifaces:
        if "loopback" not in item["line"].lower():
            return item["friendly"] or item["device_id"] or item["index"]

    return "1"


def extract_captured_ports_and_analyze(pcap_file, tshark_bin):
    all_ports = set()
    dst_ports = set()
    syn_dst_ports = set()

    if not pcap_file or not Path(pcap_file).exists() or not tshark_bin or not os.path.exists(tshark_bin):
        return [], 0, 0, 0

    try:
        tshark_cmd = [
            tshark_bin,
            "-r", str(pcap_file),
            "-T", "fields",
            "-e", "tcp.srcport",
            "-e", "tcp.dstport",
            "-e", "udp.srcport",
            "-e", "udp.dstport",
            "-e", "tcp.flags.syn",
            "-e", "tcp.flags.ack"
        ]
        res = subprocess.run(
            tshark_cmd,
            capture_output=True,
            text=True,
            timeout=12,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        )
        if res.returncode == 0 and res.stdout:
            for line in res.stdout.splitlines():
                parts = line.split('\t')
                if len(parts) >= 2:
                    tcp_src = parts[0].strip()
                    tcp_dst = parts[1].strip()
                    udp_src = parts[2].strip() if len(parts) > 2 else ""
                    udp_dst = parts[3].strip() if len(parts) > 3 else ""
                    syn_flag = parts[4].strip() if len(parts) > 4 else ""
                    ack_flag = parts[5].strip() if len(parts) > 5 else ""

                    for p in [tcp_src, tcp_dst, udp_src, udp_dst]:
                        if p.isdigit():
                            all_ports.add(int(p))

                    for dp in [tcp_dst, udp_dst]:
                        if dp.isdigit():
                            dst_ports.add(int(dp))
                            if syn_flag in ["1", "0x0002", "0x02"] and ack_flag in ["0", "0x0000", "0x00", ""]:
                                syn_dst_ports.add(int(dp))
    except Exception as e:
        print(f"Error extracting captured ports: {e}")

    sorted_ports = sorted(list(all_ports))
    return sorted_ports, len(all_ports), len(dst_ports), len(syn_dst_ports)


def extract_captured_ports(pcap_file, tshark_bin):
    ports, _, _, _ = extract_captured_ports_and_analyze(pcap_file, tshark_bin)
    return ports


def network_run(duration_seconds, preferred_interface=None):
    try:
        duration_seconds = int(duration_seconds)
    except (ValueError, TypeError):
        duration_seconds = 10

    tshark_bin = find_tshark_executable()
    if not tshark_bin:
        print("Error: TShark/Wireshark is not installed or not found on PATH.")
        return (-1, [])

    current_dir = Path(__file__).resolve().parent
    packetcaptures_path = current_dir / "packetcaptures1"
    packetcaptures_path.mkdir(parents=True, exist_ok=True)
    pcap_file = packetcaptures_path / "captured_packets.pcap"

    if pcap_file.exists():
        try:
            pcap_file.unlink()
        except Exception:
            pass

    interfaces = get_tshark_interfaces(tshark_bin)
    interface_id = select_best_interface(interfaces, preferred_name=preferred_interface)

    capture_args = [
        tshark_bin,
        "-i", str(interface_id),
        "-f", "tcp",
        "-w", str(pcap_file),
        "-a", f"duration:{duration_seconds}"
    ]

    print(f"Starting packet capture on interface '{interface_id}' for {duration_seconds}s...")

    try:
        process = subprocess.Popen(
            capture_args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )

        time.sleep(duration_seconds + 2)
        if process.poll() is None:
            process.terminate()
            time.sleep(1)
    except Exception as e:
        print(f"Error starting packet capture process: {e}")
        return (-2, [])

    if not pcap_file.exists() or pcap_file.stat().st_size == 0:
        print("No packet capture file created or file is empty.")
        return (-3, [])

    cicflowmeter_dir = current_dir / "CICFlowMeter-4.0"
    cicflowmeter_bin = cicflowmeter_dir / "bin"
    flow_csv_path = packetcaptures_path / "captured_packets.pcap_Flow.csv"

    if flow_csv_path.exists():
        try:
            flow_csv_path.unlink()
        except Exception:
            pass

    if cicflowmeter_bin.exists():
        cfm_cmd = f'cd /d "{cicflowmeter_bin}" && cfm.bat "{pcap_file}" "{packetcaptures_path}"'
        try:
            cfm_proc = subprocess.Popen(
                ["cmd", "/c", cfm_cmd],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            cfm_proc.wait(timeout=60)
        except Exception as e:
            print(f"Error executing CICFlowMeter: {e}")

    model_path = current_dir / "model_1.pkl"
    mal = 0

    if flow_csv_path.exists() and flow_csv_path.stat().st_size > 0:
        try:
            real_data = pd.read_csv(flow_csv_path)
            real_data.columns = real_data.columns.str.strip()

            col_map = {
                'Flow IAT Max': ['Flow IAT Max', 'Flow IAT Max'],
                'Bwd Pkts/s': ['Bwd Pkts/s', 'Bwd Packets/s'],
                'Fwd Pkt Len Mean': ['Fwd Pkt Len Mean', 'Fwd Packet Length Mean'],
                'Subflow Fwd Byts': ['Subflow Fwd Byts', 'Subflow Fwd Bytes'],
                'Pkt Size Avg': ['Pkt Size Avg', 'Average Packet Size', 'Pkt Len Mean'],
                'Fwd Pkt Len Max': ['Fwd Pkt Len Max', 'Fwd Packet Length Max'],
                'TotLen Fwd Pkts': ['TotLen Fwd Pkts', 'Total Length of Fwd Packets', 'Subflow Fwd Bytes'],
                'PSH Flag Cnt': ['PSH Flag Cnt', 'PSH Flag Count'],
                'Fwd Seg Size Avg': ['Fwd Seg Size Avg', 'Avg Fwd Segment Size', 'Fwd Packet Length Mean'],
                'Flow Duration': ['Flow Duration', 'Flow Duration'],
                'Init Fwd Win Byts': ['Init Fwd Win Byts', 'Init_Win_bytes_forward', 'Init Fwd Win Bytes']
            }

            def resolve_col(data, target_key):
                possible_names = col_map.get(target_key, [target_key])
                for candidate in possible_names:
                    if candidate in data.columns:
                        return candidate
                return None

            feature_pred_array = []
            for _, r in real_data.iterrows():
                fet1 = []
                for target_key in [
                    'Flow IAT Max', 'Bwd Pkts/s', 'Fwd Pkt Len Mean',
                    'Subflow Fwd Byts', 'Pkt Size Avg', 'Fwd Pkt Len Max',
                    'TotLen Fwd Pkts', 'PSH Flag Cnt', 'Fwd Seg Size Avg',
                    'Flow Duration', 'Init Fwd Win Byts'
                ]:
                    col_name = resolve_col(real_data, target_key)
                    val = r[col_name] if col_name and col_name in r else 0
                    try:
                        val = float(val)
                    except (ValueError, TypeError):
                        val = 0.0
                    fet1.append(val)
                feature_pred_array.append(fet1)

            if feature_pred_array and model_path.exists():
                array_pred = np.array(feature_pred_array)
                loaded_model = joblib.load(model_path)
                predictions = loaded_model.predict(array_pred)

                count1 = sum(1 for pred in predictions if pred == 1)
                if count1 >= 3:
                    mal = 2
        except Exception as e:
            print(f"Error evaluating ML model on flows: {e}")

    smthng_csv = packetcaptures_path / "smthng.csv"
    if smthng_csv.exists():
        try:
            smthng_csv.unlink()
        except Exception:
            pass

    tshark_command = f'"{tshark_bin}" -r "{pcap_file}" -Y "tcp" -T fields -e tcp.window_size_value -e tcp.completeness.str > "{smthng_csv}"'
    try:
        subprocess.run(
            tshark_command,
            shell=True,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except Exception as e:
        print(f"Error executing secondary tshark command: {e}")

    if smthng_csv.exists() and smthng_csv.stat().st_size > 0:
        try:
            df = pd.read_csv(smthng_csv, header=None, on_bad_lines="skip")
            if not df.empty:
                first_column = df.columns[0]
                df = df.rename(columns={first_column: 'window'})

                if df['window'].dtype == object and df['window'].str.contains('\t').any():
                    df[['window_size', 'comp_str']] = df['window'].str.split('\t', n=1, expand=True)
                else:
                    df['window_size'] = df['window']
                    df['comp_str'] = ""

                df['window_size'] = pd.to_numeric(df['window_size'], errors='coerce').fillna(0).astype(int)

                for _, row in df.iterrows():
                    w_size = row['window_size']
                    c_str = str(row.get('comp_str', ''))

                    if w_size in [513, 256] and "·F·ASS" in c_str:
                        mal = 1
                        break
                    elif w_size == 1024:
                        mal = 1
                        break
        except Exception as e:
            print(f"Error analyzing TCP window size heuristics: {e}")

    captured_ports, total_ports_count, dst_ports_count, syn_dst_count = extract_captured_ports_and_analyze(pcap_file, tshark_bin)

    dur = max(duration_seconds, 1)
    dst_port_rate = dst_ports_count / float(dur)
    total_port_rate = total_ports_count / float(dur)
    syn_port_rate = syn_dst_count / float(dur)

    # Time-Proportional Rate Threshold Rules (Ports Per Second):
    # 1. Red Alert (Code 1 — PortScan Attack):
    #    - Target Destination Port Rate >= 0.8 ports/sec AND >= 8 destination ports
    #    - OR SYN probe target rate >= 0.3 SYN/sec AND >= 4 SYN targets
    #    - OR High Total Rate >= 1.2 ports/sec AND >= 15 total ports
    if (dst_ports_count >= 8 and dst_port_rate >= 0.8) or (syn_dst_count >= 4 and syn_port_rate >= 0.3) or (total_ports_count >= 15 and total_port_rate >= 1.2):
        mal = 1
    # 2. Yellow Alert (Code 2 — Caution / Suspected Small-Scale PortScan):
    #    - Target Destination Port Rate >= 0.4 ports/sec AND >= 5 destination ports
    #    - OR Total Port Rate >= 0.6 ports/sec AND >= 10 total ports
    elif (dst_ports_count >= 5 and dst_port_rate >= 0.4) or (total_ports_count >= 10 and total_port_rate >= 0.6):
        if mal == 0:
            mal = 2

    if mal == 1:
        print(f"A portscan has been attempted on your system! (Rate: {dst_port_rate:.2f} dst-ports/s)")
        return (1, captured_ports)
    elif mal == 2:
        print(f"Mostly normal network activity, however our AI/ML model suspects a small scale PortScan activity. (Rate: {dst_port_rate:.2f} dst-ports/s)")
        return (2, captured_ports)
    else:
        print(f"Perfectly Normal Network Activity, Happy Networking! (Rate: {dst_port_rate:.2f} dst-ports/s)")
        return (3, captured_ports)
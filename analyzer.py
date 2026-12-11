import re
import random
import json
import time
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from functools import wraps

# --- Timer ---
def timer(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        start = time.time()
        result = func(*args, **kwargs)
        print(f"[TIMER] {func.__name__} took {time.time() - start:.3f}s")
        return result
    return wrapper

# --- Generator ---
def generate_logs(filename="server.log", lines=50000):
    levels = ["INFO", "WARNING", "ERROR", "CRITICAL"]
    messages = {
        "INFO": ["User logged in", "Page loaded successfully", "Request completed"],
        "WARNING": ["High memory usage", "Slow response time", "Disk almost full"],
        "ERROR": ["Failed login attempt", "Database connection failed", "404 Not Found"],
        "CRITICAL": ["Server crash detected", "Security breach attempt", "Data loss warning"]
    }
    ips = [f"192.168.1.{i}" for i in range(1, 31)]
    base_time = datetime(2026, 12, 11, 12, 0, 0)
    with open(filename, "w") as f:
        for _ in range(lines):
            dt = base_time + timedelta(seconds=random.randint(0, 7200))
            level = random.choices(levels, weights=[60, 20, 15, 5])[0]
            ip = random.choice(ips)
            msg = random.choice(messages[level])
            f.write(f"[{dt.strftime('%Y-%m-%d %H:%M:%S')}] [{level}] [{ip}] - {msg}\n")
    print(f"Generated {lines} lines")

# --- LogEntry ---
LOG_PATTERN = re.compile(r"\[(.*?)\] \[(.*?)\] \[(.*?)\] - (.*)")

class LogEntry:
    def __init__(self, raw_line):
        self.raw = raw_line.strip()
        self.timestamp = None
        self.level = None
        self.ip = None
        self.message = None
        self.valid = False
        self._parse()
    def _parse(self):
        m = LOG_PATTERN.match(self.raw)
        if not m:
            return
        try:
            ts_str, level, ip, msg = m.groups()
            self.timestamp = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
            if level not in ["INFO", "WARNING", "ERROR", "CRITICAL"]:
                return
            self.level = level
            self.ip = ip
            self.message = msg
            self.valid = True
        except Exception:
            return

# --- LogAnalyzer ---
class LogAnalyzer:
    def __init__(self, threshold=5):
        self.threshold = threshold
        self.level_counts = Counter()
        self.ip_counts = Counter()
        self.error_times_by_ip = defaultdict(list)
        self.logs_per_minute = Counter()

    # FIXED: Removed @timer here - this was causing the error / too much printing
    def process_entry(self, entry: LogEntry):
        if not entry.valid:
            return
        self.level_counts[entry.level] += 1
        self.ip_counts[entry.ip] += 1
        minute_key = entry.timestamp.replace(second=0)
        self.logs_per_minute[minute_key] += 1
        if entry.level == "ERROR":
            self.error_times_by_ip[entry.ip].append(entry.timestamp)

    @timer
    def detect_brute_force(self):
        flagged = []
        for ip, times in self.error_times_by_ip.items():
            times.sort()
            window = deque()
            for t in times:
                window.append(t)
                while window and (t - window[0]).total_seconds() > 60:
                    window.popleft()
                if len(window) >= self.threshold:
                    flagged.append(ip)
                    break
        return flagged

    def detect_spikes(self):
        if not self.logs_per_minute:
            return []
        avg = sum(self.logs_per_minute.values()) / len(self.logs_per_minute)
        threshold_val = avg * 3
        spikes = [dt.strftime("%Y-%m-%d %H:%M:%S") for dt, count in self.logs_per_minute.items() if count > threshold_val]
        return sorted(spikes)

    def build_report(self):
        return {
            "total_counts_per_level": dict(self.level_counts),
            "top_5_most_active_ips": self.ip_counts.most_common(5),
            "traffic_spikes": self.detect_spikes(),
            "flagged_brute_force_ips": self.detect_brute_force()
        }

def stream_entries(filepath):
    with open(filepath, "r") as f:
        for line in f:
            entry = LogEntry(line)
            if entry.valid:
                yield entry

def process_chunk(entries):
    analyzer = LogAnalyzer()
    for e in entries:
        analyzer.process_entry(e)
    return analyzer

@timer
def run_analysis(filepath, threshold=5, workers=4):
    all_entries = list(stream_entries(filepath))
    chunk_size = len(all_entries) // workers + 1
    chunks = [all_entries[i:i+chunk_size] for i in range(0, len(all_entries), chunk_size)]
    final = LogAnalyzer(threshold=threshold)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        results = list(executor.map(process_chunk, chunks))
    for r in results:
        final.level_counts.update(r.level_counts)
        final.ip_counts.update(r.ip_counts)
        final.logs_per_minute.update(r.logs_per_minute)
        for ip, times in r.error_times_by_ip.items():
            final.error_times_by_ip[ip].extend(times)
    return final

# --- FIXED MAIN: No argparse, auto-generate first ---
if __name__ == "__main__":
    generate_logs("server.log", 50000)
    analyzer = run_analysis("server.log", threshold=5)
    report = analyzer.build_report()
    print(json.dumps(report, indent=4))
    print("DONE - No error!")
# realtime_ids_rules_only.py
# Hybrid IDS REALTIME: Suricata RULES ONLY → BỎ ML/AI
# Theo dõi eve.json → in cảnh báo ĐỎ khi Suricata phát hiện attack
# Yêu cầu: Suricata đang chạy, ghi log vào /var/log/suricata/eve.json

import json
import time
import os
import sys
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from collections import deque

# === CẤU HÌNH ===
LOG_PATH = "/var/log/suricata/eve.json"       # File JSON lines của Suricata
OUTPUT_LOG = "detected_attacks.log"           # File log cảnh báo
DEDUPE_WINDOW_SEC = 20                        # Thời gian (giây) để tránh in lặp

# === Deduplicate cache (src, dst, sid) ===
recent_alerts = deque(maxlen=1000)

def is_duplicate(src: str, dst: str, sid: str) -> bool:
    """Kiểm tra alert trùng trong khoảng thời gian DEDUPE_WINDOW_SEC."""
    now = time.time()
    for ts, s, d, si in recent_alerts:
        if now - ts < DEDUPE_WINDOW_SEC and s == src and d == dst and si == sid:
            return True
    recent_alerts.append((now, src, dst, sid))
    return False

# === XỬ LÝ ALERT (chỉ dựa vào Suricata rule) ===
def process_alert(alert: dict):
    """Xử lý mỗi dòng JSON alert từ Suricata."""
    if alert.get("event_type") != "alert":
        return

    sig = alert.get("alert", {}).get("signature", "Unknown")
    src = alert.get("src_ip", "unknown")
    dst = alert.get("dest_ip", "unknown")
    sid = str(alert.get("alert", {}).get("signature_id", "0"))

    # Deduplicate
    if is_duplicate(src, dst, sid):
        return

    # CẢNH BÁO ĐỎ – chỉ in khi Suricata đã bắn rule
    out = (f"\n{'='*60}\n"
           f" TẤN CÔNG PHÁT HIỆN! (Suricata Rule)\n"
           f" Nguồn: {src}\n"
           f" Đích: {dst}\n"
           f" Cảnh báo: {sig}\n"
           f" SID: {sid}\n"
           f" Thời gian: {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
           f"{'='*60}\n")
    print(out)

    # Ghi log
    with open(OUTPUT_LOG, "a", encoding="utf-8") as f:
        f.write(f"{time.ctime()} | {src} -> {dst} | {sig} | sid:{sid}\n")

# === Watchdog handler ===
class EveHandler(FileSystemEventHandler):
    def __init__(self):
        self.last_size = os.path.getsize(LOG_PATH) if os.path.exists(LOG_PATH) else 0

    def on_modified(self, event):
        if os.path.abspath(event.src_path) != os.path.abspath(LOG_PATH):
            return

        try:
            stat = os.stat(LOG_PATH)
            if stat.st_size <= self.last_size:
                return

            with open(LOG_PATH, "r", encoding="utf-8") as f:
                f.seek(self.last_size)
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        alert = json.loads(line)
                        process_alert(alert)
                    except json.JSONDecodeError:
                        continue
            self.last_size = stat.st_size

        except Exception as e:
            print("Lỗi đọc eve.json:", e)

# === MAIN ===
if __name__ == "__main__":
    if not os.path.exists(LOG_PATH):
        print(f"Không tìm thấy file: {LOG_PATH}")
        print("Đảm bảo Suricata đang chạy và ghi vào eve.json")
        sys.exit(1)

    print("="*70)
    print(" HỆ THỐNG IDS REALTIME (RULES ONLY) ĐANG CHẠY")
    print(" Chỉ dùng Suricata rules – BỎ ML/AI")
    print(" Theo dõi file:", LOG_PATH)
    print(" Nhấn Ctrl+C để dừng")
    print("="*70)

    event_handler = EveHandler()
    observer = Observer()
    observer.schedule(event_handler, path=os.path.dirname(LOG_PATH) or ".", recursive=False)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        print("\nDừng hệ thống IDS realtime.")
    observer.join()


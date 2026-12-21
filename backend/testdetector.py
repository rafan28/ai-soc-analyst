from pathlib import Path

from backend.detectors.bruteforce_detector import detect_bruteforce
from backend.parsers.linux_auth_parser import parse_linux_auth_log

if __name__ == "__main__":
    sample_path = Path(__file__).resolve().parents[1] / "sample_logs" / "linux_auth.log"
    events = parse_linux_auth_log(str(sample_path))
    print(detect_bruteforce(events))

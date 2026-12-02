"""Offline capture analysis. Does not generate or alter packet captures."""
from __future__ import annotations
import argparse
import importlib
import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent

def find_tshark(explicit=None):
    candidates = [explicit, shutil.which('tshark'), r'C:\Program Files\Wireshark\tshark.exe']
    for value in candidates:
        if value and Path(value).is_file():
            return str(value)
    raise RuntimeError('Không tìm thấy tshark. Cài Wireshark hoặc dùng --tshark PATH.')

def read_capture(path, tshark):
    proc = subprocess.run([tshark, '-n', '-2', '-o', 'tcp.relative_sequence_numbers:TRUE',
                           '-o', 'tcp.analyze_sequence_numbers:TRUE', '-r', str(path), '-T', 'json'],
                          capture_output=True, text=True, encoding='utf-8', errors='replace')
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or 'tshark failed')
    packets = json.loads(proc.stdout)
    if not isinstance(packets, list):
        raise ValueError('Unexpected tshark JSON shape')
    return packets

def main():
    p = argparse.ArgumentParser(description='Phân tích đồ án DNS / SMTP / traceroute từ capture thật')
    p.add_argument('--input', type=Path, default=ROOT)
    p.add_argument('--output', type=Path, default=ROOT/'output')
    p.add_argument('--tshark')
    p.add_argument('--ids', nargs='+', default=['25120355','25120362','25120341'])
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    tshark = find_tshark(args.tshark)
    results = {}
    for kind, filename in [('dns','dns_udp_tcp.pcapng'), ('smtp','smtp-2026.pcapng'), ('traceroute','traceroute.pcapng')]:
        candidates = [args.input/filename, args.input/'Package'/filename]
        capture = next((x for x in candidates if x.is_file()), None)
        if capture is None:
            results[kind] = {'status':'MISSING_CAPTURE', 'required_file':filename,
                             'note':'Chưa có bằng chứng; không thể kết luận kết quả thực nghiệm.'}
            continue
        try:
            packets = read_capture(capture, tshark)
            (args.output/f'{kind}-packets.json').write_text(json.dumps(packets, ensure_ascii=False, indent=2),encoding='utf-8')
            analysis = importlib.import_module(f'analyzers.{kind}').analyze(packets)
            results[kind] = {'status':'ANALYZED_NOT_REVIEWED', 'source':str(capture.resolve()),
                             'packet_count':len(packets), 'analysis':analysis}
        except Exception as exc:
            results[kind] = {'status':'ANALYSIS_ERROR', 'source':str(capture), 'error':str(exc)}
    (args.output/'analysis.json').write_text(json.dumps(results,ensure_ascii=False,indent=2),encoding='utf-8')
    from reporting import render_report
    render_report(results, args.output/'report.html', student_ids=args.ids)
    print(f'Đã ghi {args.output.resolve()}. Báo cáo nháp chưa thay thế ảnh đánh dấu và console log.')
    return 1 if any(v['status']=='ANALYSIS_ERROR' for v in results.values()) else 0

if __name__ == '__main__':
    raise SystemExit(main())

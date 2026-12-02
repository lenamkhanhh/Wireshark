"""Reproduce the final report's critical observations from the submitted captures."""
from pathlib import Path
import csv, io, json, subprocess
import struct
from collections import defaultdict
from decimal import Decimal

ROOT=Path(__file__).resolve().parents[1]
TSHARK=r'C:\Program Files\Wireshark\tshark.exe'

def fields(file, display_filter, names):
    command=[TSHARK,'-n','-2','-r',str(ROOT/file),'-Y',display_filter,'-T','fields']
    for n in names:command+=['-e',n]
    result=subprocess.run(command,capture_output=True,text=True,encoding='utf-8',check=True)
    return list(csv.reader(io.StringIO(result.stdout),delimiter='\t'))

def record_sizes(message):
    def name_end(pos):
        while message[pos]:
            if message[pos] & 0xc0 == 0xc0:return pos+2
            pos+=1+message[pos]
        return pos+1
    _,_,questions,answers,authority,additional=struct.unpack('!6H',message[:12])
    pos=12
    for _ in range(questions):pos=name_end(pos)+4
    overhead=pos
    totals=defaultdict(lambda:[0,0])
    for section,count in [('Answer',answers),('Authority',authority),('Additional',additional)]:
        for _ in range(count):
            start=pos; pos=name_end(pos)
            kind,cls,ttl,length=struct.unpack('!HHIH',message[pos:pos+10])
            pos+=10+length
            totals[(section,kind)][0]+=1; totals[(section,kind)][1]+=pos-start
    assert pos==len(message)
    return overhead,totals

def main():
    dns='Package/dns_udp_tcp.pcapng'; trace='Package/traceroute.pcapng'
    rows=fields(dns,'frame.number == 3 || frame.number == 4 || frame.number == 6 || frame.number == 7 || frame.number == 12 || frame.number == 22 || frame.number == 30 || frame.number == 36',['frame.number','frame.time_relative'])
    times={int(x[0]):Decimal(x[1]) for x in rows}
    durations={name:float((times[b]-times[a])*1000) for name,a,b in [('udp_A_ms',3,4),('udp_A_AAAA_ms',3,6),('forced_TCP_start_to_A_ms',7,12),('forced_TCP_start_to_last_ms',7,22),('fallback_start_to_answer_ms',30,36)]}
    q=fields(dns,'frame.number == 25',['udp.payload'])[0][0]
    wire=bytes.fromhex(q)
    assert wire[12]==0 and wire[13:15]==b'\x00\x02' and wire[15:17]==b'\x00\x01'
    echo=fields(trace,'icmp.type == 8 && !(icmp.type == 11 || icmp.type == 3) && ip.dst == 8.8.8.8 && icmp.ident == 498',['frame.number','ip.ttl','icmp.seq'])
    assert len(echo)==50
    udp=fields(trace,'udp && !icmp && ip.dst == 8.8.8.8',['frame.number','udp.payload'])
    probes=[r for r in udp if len(r)>1 and r[1].replace(':','')==bytes(range(0x40,0x60)).hex()]
    assert len(probes)==60
    assert not fields(trace,'icmp.type == 3',['frame.number'])
    sample=fields(trace,'frame.number == 90 || frame.number == 153 || frame.number == 154 || frame.number == 176',['frame.number','frame.time_relative','ip.ttl','icmp.type','icmp.code','icmp.ident','icmp.seq'])
    root_payload=bytes.fromhex(fields(dns,'frame.number == 36',['tcp.payload'])[0][0])
    root_size,root_records=record_sizes(root_payload[2:])
    google_payload=bytes.fromhex(fields(dns,'frame.number == 4',['udp.payload'])[0][0])
    google_size,google_records=record_sizes(google_payload)
    # Remove references to screenshots never captured after the user stopped UI control.
    p=ROOT/'docs/part1-dns.md'; text=p.read_text(encoding='utf-8')
    text=text.replace(', [byte QNAME root `00`](../evidence/dns-root-zero-label.png)','')
    p.write_text(text,encoding='utf-8')
    p=ROOT/'docs/part3-traceroute.md'; text=p.read_text(encoding='utf-8')
    for old in ('`A` đến `_`','`A`–`_`','`A...`','A..._'):
        text=text.replace(old,'`0x40–0x5f`' if not old=='A..._' else '0x40–0x5f')
    text='\n'.join(line for line in text.splitlines() if 'trace-echo-early-late.png' not in line)+'\n'
    service_note='Chỉ probe đầu tiên (frame 1) dùng cổng đích UDP/53; probe này nhận Time Exceeded từ hop 1 (reply frame 17), nên không phải bằng chứng rằng dịch vụ DNS của 8.8.8.8 đã nhận nó. Các probe sau tăng cổng đích từ 54 đến 112. Vì vậy không có probe nào trong lần trace này được chứng minh đã tới dịch vụ DNS đích.'
    if service_note not in text:
        text=text.replace('## Danh mục ảnh bằng chứng',service_note+'\n\n## Danh mục ảnh bằng chứng')
    p.write_text(text,encoding='utf-8')
    extra=['# Dữ liệu đối chiếu bổ sung','',
           'Các bảng dưới đây được xuất trực tiếp bằng TShark từ hai capture nộp. Đây là bảng trường/byte, không phải ảnh chụp giao diện Wireshark.','',
           '## Root QNAME (DNS frame 25)','',
           '| Thành phần | Offset trong DNS message (từ 0) | Byte trên dây | Ý nghĩa |',
           '|---|---:|---|---|',
           f'| Header | 0–11 | `{wire[:12].hex(" ")}` | ID, flags và bốn section counts |',
           '| QNAME | 12 | `00` | Nhãn gốc rỗng; tên `.` |',
           '| QTYPE | 13–14 | `00 02` | NS |',
           '| QCLASS | 15–16 | `00 01` | IN |','',
           '## ICMP: probe đã phát và dòng console','',
           '| Frame | Thời gian (s) | IP TTL | Type | Code | Identifier | Sequence |',
           '|---:|---:|---:|---:|---:|---:|---:|']
    extra += ['| '+' | '.join(row)+' |' for row in sample]
    extra += ['', 'Frame 154 (TTL 14/sequence 40) được gửi trước Echo Reply frame 176 cho sequence 39 ở TTL 13. Vì vậy số dòng in ra không phải tổng số probe đã được phát. Flow có 50 Echo Request, còn console chỉ in 13 hop (39 vị trí probe).','',
              '## Kết quả kiểm tra thời gian','', '| Mốc đo | ms |','|---|---:|']
    extra += [f'| {key} | {value:.6f} |' for key,value in durations.items()]
    extra+=['','## Kích thước RR sau nén tên trên dây','','| Message / thành phần | Số RR | Tổng byte trên dây |','|---|---:|---:|',f'| Root frame 36: header + Question | — | {root_size} |']
    names={1:'A',2:'NS',28:'AAAA'}
    extra += [f'| Root {section}: {names.get(kind,kind)} | {count} | {size} |' for (section,kind),(count,size) in root_records.items()]
    extra += [f'| Tổng DNS root frame 36 | 24 | {len(root_payload)-2} |',f'| Google frame 4: header + Question | — | {google_size} |']
    extra += [f'| Google {section}: {names.get(kind,kind)} | {count} | {size} |' for (section,kind),(count,size) in google_records.items()]
    extra += [f'| Tổng DNS Google frame 4 | 3 | {len(google_payload)} |','','Số byte RR gồm NAME đã nén, TYPE, CLASS, TTL, RDLENGTH và RDATA; không chỉ RDATA. Hai byte tiền tố TCP nằm ngoài DNS message 520 byte.']
    (ROOT/'docs/packet-details.md').write_text('\n'.join(extra)+'\n',encoding='utf-8')
    manifest=json.loads((ROOT/'evidence/manifest.json').read_text(encoding='utf-8'))
    audit={'dns_durations_ms':durations,'root_QNAME_wire':wire[12:13].hex(),'udp_probe_count':len(probes),'udp_probe_payload_hex':bytes(range(0x40,0x60)).hex(),'icmp_echo_probe_count':len(echo),'icmp_destination_unreachable_count':0,'GUI_screenshots':len(manifest),'remaining_GUI_detail_views':['DNS frame25 root QNAME byte00','ICMP early vs late TTL/sequence view'],'note':'Both details are answered and corroborated by source-packet tables; dedicated GUI views are not included.'}
    (ROOT/'docs/final-audit.json').write_text(json.dumps(audit,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(audit,ensure_ascii=False,indent=2))

if __name__=='__main__':main()

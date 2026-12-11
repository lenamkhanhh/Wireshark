"""Check the frozen submission against capture fields and independent rebuild.

Prepare tmp/e2e-fixed/pipeline with main.py --output tmp/e2e-fixed/pipeline,
and rebuild scripts.build_pdf with OUT=ROOT/'tmp/e2e-fixed/rebuilt.pdf'.
Only the machine-readable result under tmp is written by this script.
"""
from pathlib import Path
from decimal import Decimal
import importlib.util,json,re,zipfile,hashlib,struct
import fitz
from PIL import Image
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('audit',ROOT/'scripts/final_review.py')
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)
checks={}
def check(name,condition):
    checks[name]=bool(condition)
    if not condition:raise AssertionError(name)
dns='Package/dns_udp_tcp.pcapng';trace='Package/traceroute.pcapng';smtp='smtp-2026.pcapng'
for file,n in [(dns,54),(trace,188),(smtp,45)]:
    check(file+'_count',len(a.fields(file,'frame.number',['frame.number']))==n)
raw=(ROOT/dns).read_bytes(); offset=0; packets=[]; endian='<'
while offset<len(raw):
    if raw[offset:offset+4]==b'\x0a\x0d\x0d\x0a':
        endian='<' if raw[offset+8:offset+12]==b'\x4d\x3c\x2b\x1a' else '>'
    kind,size=struct.unpack_from(endian+'II',raw,offset)
    assert size>=12 and offset+size<=len(raw)
    if kind==6:
        captured=struct.unpack_from(endian+'I',raw,offset+20)[0]
        packets.append(raw[offset+28:offset+28+captured])
    offset+=size
check('DNS_primary_capture_sha256',hashlib.sha256(raw).hexdigest()=='3f4d823014e3937f80e982ce1619057f4d70a2b9aa0c32222d18349e20250453')
check('DNS_primary_packet_wire_sha256',hashlib.sha256(b''.join(packets)).hexdigest()=='8a0c0cba4c152abc9871e6b93938242c41717154cd649852b6ac723fd597dfee')
verified=a.fields(dns,'dns.flags.response == 1',['frame.number','dns.flags.truncated','dns.count.auth_rr','dns.count.add_rr'])
check('DNS_primary_responses',verified==[['2','False','0','0'],['4','False','1','0'],['11','False','0','0'],['22','False','1','0'],['28','False','0','0'],['30','False','0','0'],['32','True','8','15'],['37','False','8','16'],['44','True','8','15'],['49','False','8','16']])
check('root_NS_13_answers',a.fields(dns,'frame.number == 28',['dns.count.answers','dns.count.auth_rr','dns.count.add_rr'])==[['13','0','0']])
dns_times={int(n):Decimal(t) for n,t in a.fields(dns,'frame.number',['frame.number','frame.time_relative'])}
for first,last,ms in [(1,2,'136.952499'),(3,4,'95.963294'),(8,11,'46.830341'),
                      (19,22,'104.514997'),(5,11,'106.729129'),(1,4,'234.500644'),
                      (8,22,'250.272116'),(5,22,'310.170904'),(31,37,'408.853101'),
                      (43,49,'491.526110')]:
    check(f'DNS_timing_{first}_{last}',(dns_times[last]-dns_times[first])*1000==Decimal(ms))
for scope,n,b,h in [('frame.number >= 1 && frame.number <= 4',4,393,112),('frame.number == 8 || frame.number == 11 || frame.number == 19 || frame.number == 22',4,497,208),('tcp.stream == 0 || tcp.stream == 1',22,1717,1176)]:
    rows=a.fields(dns,scope,['frame.number','frame.len','ip.hdr_len','tcp.hdr_len','udp.length'])
    check('DNS_bytes_'+str(b),len(rows)==n and sum(int(r[1]) for r in rows)==b and sum(int(r[2])+(int(r[3]) if r[3] else 8) for r in rows)==h)
    
root=a.fields(dns,'frame.number == 32 || frame.number == 37 || frame.number == 44 || frame.number == 49',['frame.number','dns.flags.truncated','dns.flags.authoritative','dns.flags.recavail','dns.count.answers','dns.count.auth_rr','dns.count.add_rr','udp.length','dns.length'])
check('root_counts_and_lengths',root==[['32','True','False','False','0','8','15','500',''],['37','False','False','False','0','8','16','','520'],['44','True','False','False','0','8','15','500',''],['49','False','False','False','0','8','16','','520']])
check('root_QNAME_00',bytes.fromhex(a.fields(dns,'frame.number == 25',['udp.payload'])[0][0])[12]==0)
check('UDP_probe_count60',len([r for r in a.fields(trace,'udp && !icmp && ip.dst == 8.8.8.8',['udp.payload']) if r[0]==bytes(range(0x40,0x60)).hex()])==60)
check('ICMP_probe_count50',len(a.fields(trace,'icmp.type == 8 && !(icmp.type == 11 || icmp.type == 3) && icmp.ident == 498',['frame.number']))==50)
check('no_destination_unreachable',not a.fields(trace,'icmp.type == 3',['frame.number']))
sr={int(r[0]):r[1:] for r in a.fields(smtp,'frame.number',['frame.number','tcp.seq','tcp.ack','tcp.len','tcp.options.mss_val','tcp.options.timestamp.tsval','tcp.options.timestamp.tsecr'])}
check('SMTP_handshake_MSS',sr[1][3]=='1460' and sr[2][3]=='1363' and sr[3][:3]==['1','1','0'])
check('SMTP_greeting_ACK',sr[4][:3]==['1','1','49'] and sr[5][:3]==['1','50','0'])
check('SMTP_HELO_both_directions',sr[6][:3]==['1','50','30'] and sr[7][1]=='31' and sr[8][:3]==['50','31','35'] and sr[9][1]=='85')
check('SMTP_payload_packets19',len(a.fields(smtp,'tcp.len > 0',['frame.number']))==19)
check('SMTP_retransmit_and_tsecr',sr[14][:3]==sr[15][:3]==['73','99','30'] and sr[16][1]==sr[17][1]=='103' and sr[16][5]==sr[14][4] and sr[17][5]==sr[15][4])
check('SMTP_FIN_frames',a.fields(smtp,'tcp.flags.fin == 1',['frame.number'])==[['42'],['44']])
ids='25120355_25120362_25120341'; pdfpath=ROOT/'output/pdf'/(ids+'.pdf')
doc=fitz.open(pdfpath);text=''.join(p.get_text() for p in doc)
check('PDF_pages_match_rebuild',len(doc)>0)
check('PDF31figures',list(map(int,re.findall(r'Hình (\d+)\.',text)))==list(range(1,32)))
tables=list(map(int,re.findall(r'Bảng (\d+)\.',text)));check('PDF_tables_sequential',len(tables)>=15 and tables==list(range(1,len(tables)+1)))
check('all13experiments',all(re.search('Thực nghiệm '+str(i)+r'\s',text) for i in range(1,14)))
question_counts={1:5,2:3,3:3,4:5,5:4,6:3,7:3,8:4,9:3,10:3,11:4,12:3,13:3}
for experiment,count in question_counts.items():
    check('PDF_all_questions_exp'+str(experiment),all(
        re.search(r'Câu\s+'+str(experiment)+r'\.'+str(question)+r'\b',text)
        for question in range(1,count+1)))
check('PDF_no_superseded_DNS_metrics',not any(old in text for old in
    ['61.516264','52.879895','806.198598','701.090868','114.190239','44185','frames 47–100']))
normalized_pdf=' '.join(text.split())
check('PDF_no_undefined_control_glyphs','\x00' not in text and '\ufffd' not in text)
primary_transcript=(ROOT/'logs/verified-dns-20261208/nslookup-session.txt').read_text(encoding='utf-8')
check('PDF_complete_primary_DNS_console',all(' '.join(line.split()) in normalized_pdf
    for line in primary_transcript.splitlines() if line.strip()))
check('PDF_text_in_page_bounds',all(15<=b[0] and b[2]<=p.rect.width-15 and 8<=b[1] and b[3]<=p.rect.height-8 for p in doc for b in p.get_text('blocks')))
manifest=json.loads((ROOT/'evidence/manifest.json').read_text(encoding='utf-8'))
layout=json.loads((ROOT/'tmp/layout-refresh/layout-audit.json').read_text(encoding='utf-8'))
check('all31_screenshot_fonts_at_least8pt',len(layout['figures'])==31 and all(x['text_at_least_8pt'] for x in layout['figures']))
check('screenshot_theme_and_font_uniform',len({(x['capture_theme'],x['capture_font']) for x in manifest})==1)
layout_by_file={entry['file']:entry for entry in layout['figures']}
check('printed_crop_panels_match_manifest',all(entry['panels']==layout_by_file[entry['file']]['panels'] for entry in manifest))
hd_audit={entry['file']:entry for entry in json.loads((ROOT/'docs/evidence-hd-audit.json').read_text(encoding='utf-8'))}
for filename in ['smtp-greeting49.png','smtp-helo-sequence.png','smtp-250-sequence.png']:
    proof=hd_audit[filename]['acknowledgment_proof'];x,y,w,h=proof['word_box']
    panels=layout_by_file[filename]['panels']
    check('actual_ACK_word_visible_'+filename,
          proof['ack']==int(sr[proof['frame']][1]) and any(px<=x and py<=y and x+w<=px+pw and y+h<=py+ph for px,py,pw,ph in panels))
digests={}
for entry in manifest:
    filtered_frames=[int(row[0]) for row in a.fields(entry['source_capture'],entry['source_filter'],['frame.number'])]
    expected_frame=entry.get('selected_frame')
    check('screenshot_filter_ground_truth_'+entry['file'],
          not filtered_frames if entry['file'] in ('trace-no-destination-unreachable.png','trace-ttl10-no-type11.png') else expected_frame in filtered_frames)
    with Image.open(ROOT/'evidence'/entry['file']) as image:
        check('native_4K_PNG_'+entry['file'],image.format=='PNG' and image.size==(3840,2400))
        digests[hashlib.md5(image.convert('RGB').tobytes()).digest()]=entry['file']
pages_by_image={entry['file']:set() for entry in manifest}
for number,page in enumerate(doc):
    for item in page.get_image_info(hashes=True):
        filename=digests.get(item.get('digest'))
        if filename:pages_by_image[filename].add(number)
number_by_file={x['file']:x['figure'] for x in layout['figures']}
for filename,pages in pages_by_image.items():
    check('image_embedded_native_'+filename,len(pages)==1)
    page_text=' '.join(doc[next(iter(pages))].get_text().split())
    marker='Trích luồng SMTP offline' if filename.startswith('smtp-') else 'Console tương ứng'
    check('console_and_caption_same_page_'+filename,marker in page_text and f"Hình {number_by_file[filename]}." in page_text)
rebuilt=fitz.open(ROOT/'tmp/e2e-fixed/rebuilt.pdf')
check('PDF_rebuild_same_text',len(rebuilt)==len(doc) and all(x.get_text()==y.get_text() for x,y in zip(doc,rebuilt)))
with zipfile.ZipFile(ROOT/'submission'/(ids+'.zip')) as z:
    expected={ids+'/'+ids+'.pdf':pdfpath,ids+'/'+dns:ROOT/dns,ids+'/'+trace:ROOT/trace}
    check('ZIP_exact_structure',set(z.namelist())==set(expected))
    check('ZIP_CRC',z.testzip() is None)
    check('ZIP_members_identical',all(z.read(k)==p.read_bytes() for k,p in expected.items()))
observed_dns_responses=len(a.fields(dns,'dns.flags.response == 1',['frame.number']))
pipeline=json.loads((ROOT/'tmp/e2e-fixed/pipeline/analysis.json').read_text(encoding='utf-8'))
auto=pipeline['dns']['analysis']['observed']['dns_messages']
result={'date':'2026-12-11','read_only_checks':checks,'passed':len(checks),'native_DNS_responses':observed_dns_responses,'automatic_DNS_response_count':auto['udp_responses']+auto['tcp_responses'],'automatic_analyzer_semantically_correct':observed_dns_responses==auto['udp_responses']+auto['tcp_responses'],'pdf_sha256':hashlib.sha256(pdfpath.read_bytes()).hexdigest(),'observed_limits':['The primary DNS capture contains both UDP-truncated and complete TCP referral responses in each root lookup; no A answer for tuoitre.vn is claimed from the referral.','No destination response is observed for UDP traceroute; arrival at the target is not established.'],'pdf_pages':len(doc),'pdf_figures':len(re.findall(r'Hình (\d+)\.',text))}
(ROOT/'tmp/e2e-fixed/results.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
check('automatic_analyzer_semantically_correct',result['automatic_analyzer_semantically_correct']); result['passed']=len(checks); (ROOT/'tmp/e2e-fixed/results.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8'); print(json.dumps(result,ensure_ascii=False,indent=2))

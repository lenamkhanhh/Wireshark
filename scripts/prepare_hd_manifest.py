"""Annotate unaltered Xvfb screenshots and select coherent publication panels."""
import hashlib,json,re,shutil
from pathlib import Path
from PIL import Image
ROOT=Path(__file__).resolve().parents[1]
WORK=ROOT/'tmp/evidence-hd'

def padded(box,pad=8):
 x,y,w,h=box
 return [max(0,x-pad),max(0,y-pad),w+2*pad,h+2*pad]

def merge_lines(lines):
 result=[]
 for line in sorted(lines,key=lambda x:(x['box'][1],x['box'][0])):
  b=padded(line['box'])
  if result and abs((result[-1][1]+result[-1][3])-b[1])<22 and abs(result[-1][0]-b[0])<180:
   a=result[-1];right=max(a[0]+a[2],b[0]+b[2]);bottom=max(a[1]+a[3],b[1]+b[3]);a[0]=min(a[0],b[0]);a[2]=right-a[0];a[3]=bottom-a[1]
  else:result.append(b)
 return result

def panel(lines,min_width=1180):
 x=0;y=max(705,min(l['box'][1] for l in lines)-6)
 bottom=min(2325,max(l['box'][1]+l['box'][3] for l in lines)+6)
 right=min(1908,max(min_width,max(l['box'][0]+l['box'][2] for l in lines)+24))
 return [x,y,right,bottom-y]

def selected_hex_boxes(path):
 """Measure native blue selection in byte pane; never alter source pixels."""
 with Image.open(path) as im:
  roi=im.crop((2020,705,3060,1100)).convert('RGB')
  counts=roi.getcolors(roi.width*roi.height)
  choices=[(n,c) for n,c in counts if c[2]>c[0]+45 and c[1]>c[0]+35 and c[0]<130]
  if not choices:return []
  _,color=max(choices)
  rows=[];pixels=roi.load()
  for y in range(roi.height):
   xs=[x for x in range(roi.width) if pixels[x,y]==color]
   if len(xs)>8:rows.append((y,min(xs),max(xs)))
  groups=[]
  for row in rows:
   if groups and row[0]<=groups[-1][-1][0]+1:groups[-1].append(row)
   else:groups.append([row])
  return [[2020+min(r[1] for r in group)-3,705+group[0][0]-3,
           max(r[2] for r in group)-min(r[1] for r in group)+7,group[-1][0]-group[0][0]+7]
          for group in groups if len(group)>8]

def main():
 specs=json.loads((ROOT/'docs/evidence-hd-specs.json').read_text(encoding='utf-8'))
 manifest=json.loads((ROOT/'evidence/manifest.json').read_text(encoding='utf-8'))
 captions=json.loads((ROOT/'docs/captions.vi.json').read_text(encoding='utf-8'))
 lookup={s['file']:s for s in specs};audit=[]
 for item in manifest:
  name=item['file'];s=lookup[name];source=WORK/name
  with Image.open(source) as im:
   assert im.size==(3840,2400) and im.format=='PNG',(name,im.size,im.format)
  lines=json.loads((WORK/(Path(name).stem+'.ocr.json')).read_text(encoding='utf-8'))
  detail=[l for l in lines if l['box'][0]<1900 and 705<=l['box'][1]<2325]
  # Thin UI rules may inflate an OCR line box; retain its native monospace
  # text extent rather than letting the rule determine the publication crop.
  for line in detail:
   if line['box'][2]>1800 and len(line['text'])<50:
    line['box'][2]=min(line['box'][2],len(line['text'])*20+60)
  context_x=None
  for l in lines:
   if 174<=l['box'][1]<218:
    for word in l.get('words',[]):
     if word['text'].lower()=='context':context_x=word['box'][0]-4
  matches=[];missing=[]
  for pattern in s['targets']:
   found=[l for l in detail if re.search(pattern,l['text'],re.I)]
   if found:matches.extend(found)
   else:missing.append(pattern)
  # Full protocol context is retained between the first and last marked fields.
  unique={tuple(l['box']):l for l in matches};matches=list(unique.values())
  panels=[];boxes=merge_lines(matches)
  if not s['expand']:
   rows=[l for l in lines if 174<=l['box'][1]<s.get('splitter',700)-15]
   if name in ('trace-no-destination-unreachable.png','trace-ttl10-no-type11.png'):
    panels=[[0,116,1750,250],[2440,2348,1100,52]]
    boxes=[[35,120,850,52],[2520,2355,740,40]]
   elif name=='trace-ttl10-no-matched-reply.png':
    right=context_x or 1180
    bottom=max(l['box'][1]+l['box'][3] for l in rows)+8
    panels=[[0,116,right,bottom-116],[2440,2348,1100,52]]
    boxes=[[35,120,min(850,right-42),52],[8,218,right-16,bottom-226],[2520,2355,740,40]]
   else:
    assert rows,name
    right=context_x or min(1870,max(l['box'][0]+l['box'][2] for l in rows)+25)
    bottom=max(l['box'][1]+l['box'][3] for l in rows)+20
    panels=[[0,174,right,bottom-174]]
    boxes=[[8,218,max(1150,min(1840,right)-16),bottom-228]]
  elif matches:
   panels=[panel(matches)]
   if s.get('seek') in ['Queries','Answers']:
    anchors=[l for l in detail if re.fullmatch('[^A-Za-z]*'+s['seek'],l['text'],re.I)]
    if anchors and anchors[0]['box'][1]<panels[0][1]:
     bottom=panels[0][1]+panels[0][3];panels[0][1]=anchors[0]['box'][1]-6;panels[0][3]=bottom-panels[0][1]
   # Include the protocol title directly preceding the evidence, if nearby.
   prior=[l for l in detail if l['box'][1]<panels[0][1] and any(p.lower() in l['text'].lower() for p in s['expand'])]
   if prior and panels[0][1]-prior[-1]['box'][1]<220:
    last=panels[0][1]+panels[0][3];panels[0][1]=prior[-1]['box'][1]-6;panels[0][3]=last-panels[0][1]
   # Keep a compact packet-grid context where two packets supply the evidence.
   if name in ['dns-udp-query-header.png','smtp-handshake-ack.png','smtp-greeting49.png','smtp-helo-sequence.png','smtp-250-sequence.png','smtp-retransmission.png','smtp-fin.png','trace-udp-first6.png','trace-multipath.png']:
    rows=[l for l in lines if 174<=l['box'][1]<650]
    right=context_x or min(1870,max(l['box'][0]+l['box'][2] for l in rows)+20)
    if name in ['smtp-greeting49.png','smtp-helo-sequence.png','smtp-250-sequence.png']:
     flag_headers=[word for line in rows if line['box'][1]<218 for word in line.get('words',[]) if word['text'].lower()=='flags']
     if flag_headers:right=flag_headers[0]['box'][0]-3
    bottom=max(l['box'][1]+l['box'][3] for l in rows)+12
    panels.insert(0,[0,174,right,bottom-174])
    boxes.insert(0,[8,218,max(1150,right-16),bottom-226])
   if name in ['dns-root-qname.png','dns-question-encoding.png','dns-tcp-length28.png','smtp-imf-endmarker.png']:
    hexlines=[l for l in lines if l['box'][0]>=1920 and 705<=l['box'][1]<1100]
    if hexlines:
     bottom=max(l['box'][1]+l['box'][3] for l in hexlines)+14
     panels.append([1924,705,1640,min(420,bottom-705)])
     boxes.extend(selected_hex_boxes(source) or [[2045,710,940,max(55,min(380,bottom-722))]])
  else:
   raise ValueError('No required evidence fields detected: '+name)
  # A coherent pane must retain intermediate explanations too, rather than
  # cutting a non-target line at the width of a shorter target label.
  for p in panels:
   if p[0]==0 and p[1]>=705:
    within=[l for l in detail if l['box'][1]>=p[1] and l['box'][1]+l['box'][3]<=p[1]+p[3]]
    if within:p[2]=min(1870,max(p[2],max(l['box'][0]+l['box'][2] for l in within)+12))
  # Restrict annotation boxes to the coherent captured areas selected above.
  kept=[]
  for x,y,w,h in boxes:
   for p in panels:
    x0=max(x,p[0]+2);y0=max(y,p[1]+2);x1=min(x+w,p[0]+p[2]-2);y1=min(y+h,p[1]+p[3]-2)
    if x1-x0>=8 and y1-y0>=8:kept.append([x0,y0,x1-x0,y1-y0])
  item.update(boxes=kept,panels=panels,text_px=32,
     capture_resolution=[3840,2400],capture_theme='Qt Fusion light',capture_font='DejaVu Sans Mono 12 pt, 2x',
     source_capture=s['source'],source_filter=s['filter'],selected_frame=s['frame'])
  item['caption']=captions.get(name,item['caption'])
  if name in ('trace-no-destination-unreachable.png','trace-ttl10-no-type11.png'):item['selected_frame']=None
  shutil.copyfile(source,ROOT/'evidence'/name)
  audit.append(dict(file=name,sha256=hashlib.sha256(source.read_bytes()).hexdigest(),panels=panels,
                    matched_lines=[l['text'] for l in matches],unmatched_ocr_patterns=missing))
  ack_targets={'smtp-greeting49.png':(5,50),'smtp-helo-sequence.png':(7,31),'smtp-250-sequence.png':(9,85)}
  if name in ack_targets:
   frame,ack=ack_targets[name]
   packet_rows=[line for line in lines if 218<=line['box'][1]<650 and re.match(r'^\W*'+str(frame)+r'\s',line['text'])]
   words=[word for line in packet_rows for word in line.get('words',[]) if word['text']==str(ack)]
   if not words:raise ValueError('ACK value not found in native packet grid: '+name)
   audit[-1]['acknowledgment_proof']={'frame':frame,'ack':ack,'word_box':words[0]['box']}
 (ROOT/'evidence/manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
 (ROOT/'docs/evidence-hd-audit.json').write_text(json.dumps(audit,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
 print('Prepared',len(audit),'native 3840x2400 screenshots')

if __name__=='__main__':main()

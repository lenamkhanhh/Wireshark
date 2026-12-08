"""Real Wireshark screenshots on isolated Xvfb only; no Windows UI access."""
import argparse
import csv
import io
import json
import os
import re
from pathlib import Path
import subprocess
import time
from PIL import ImageGrab, Image

ROOT=Path(__file__).resolve().parents[1]
WORK=ROOT/'tmp'/'evidence-hd'
WORK.mkdir(parents=True,exist_ok=True)
DISPLAY=os.environ.get('WIRESHARK_EVIDENCE_DISPLAY',':92')
if DISPLAY not in {':92',':93',':94',':95',':96'}:
    raise RuntimeError('Only task-owned Xvfb displays :92 through :96 are permitted')
ENV=os.environ.copy()
ENV.update(DISPLAY=DISPLAY,QT_QPA_PLATFORM='xcb',QT_STYLE_OVERRIDE='Fusion',
           QT_SCALE_FACTOR='2',WIRESHARK_CONFIG_DIR=str(WORK/'config'),
           XDG_RUNTIME_DIR=str(WORK/'runtime'))
ENV.pop('WAYLAND_DISPLAY',None)
Path(ENV['XDG_RUNTIME_DIR']).mkdir(exist_ok=True)
Path(ENV['XDG_RUNTIME_DIR']).chmod(0o700)
Path(ENV['WIRESHARK_CONFIG_DIR']).mkdir(exist_ok=True)

def xdo(*args):
    return subprocess.check_output(['xdotool',*map(str,args)],env=ENV,text=True).strip()

def click(x,y):
    xdo('mousemove',x,y);xdo('click',1);xdo('mousemove',3800,40)

def screenshot(path):
    ImageGrab.grab(xdisplay=DISPLAY).save(path)

def ocr_region(path, region):
    xoff,yoff,right,bottom=region
    cropped=path.with_suffix('.ocr-region.png')
    # OCR-only working crop; the screenshot used as evidence is never edited.
    with Image.open(path) as im:im.crop(region).save(cropped)
    result=subprocess.run(['tesseract',str(cropped),'stdout','--psm','6','tsv'],capture_output=True,text=True,check=True)
    rows=list(csv.DictReader(io.StringIO(result.stdout),delimiter='\t',quoting=csv.QUOTE_NONE))
    lines={}
    for r in rows:
        if r.get('text','').strip() and float(r['conf'])>15:
            key=(r['page_num'],r['block_num'],r['par_num'],r['line_num'])
            lines.setdefault(key,[]).append(r)
    output=[]
    for group in lines.values():
        x=min(int(r['left']) for r in group);y=min(int(r['top']) for r in group)
        right=max(int(r['left'])+int(r['width']) for r in group)
        bottom=max(int(r['top'])+int(r['height']) for r in group)
        output.append(dict(text=' '.join(r['text'] for r in group),box=[x+xoff,y+yoff,right-x,bottom-y],
            words=[dict(text=r['text'],box=[int(r['left'])+xoff,int(r['top'])+yoff,int(r['width']),int(r['height'])]) for r in group]))
    return output

def ocr(path):
    return sum((ocr_region(path,r) for r in [(0,174,3840,650),(0,705,1916,2325),(1924,705,3840,1200),(0,2350,3840,2400)]),[])

def tree_ocr(path):
    return ocr_region(path,(0,705,1916,2325))

def capture(spec):
    name=spec['file'].removesuffix('.png')
    source=spec.get('source','Package/dns_udp_tcp.pcapng')
    out=WORK/(name+'.png')
    columns=spec.get('columns','"No.","%m","Time","%t","Protocol","%p","Info","%i"')
    with open(WORK/(name+'.log'),'w') as log:
        proc=subprocess.Popen(['wireshark','-n','-r',str(ROOT/source),'-Y',spec['filter'],
          '-g',str(spec.get('frame',1)),'-o','gui.qt.font_name:DejaVu Sans Mono,12,-1,5,50,0,0,0,0,0',
          '-o','gui.column.format:'+columns],
          env=ENV,stdout=log,stderr=log)
        try:
            deadline=time.monotonic()+80;wid=None
            while time.monotonic()<deadline:
                time.sleep(1)
                try:
                    for item in xdo('search','--onlyvisible','--pid',proc.pid).splitlines():
                        if Path(source).name in xdo('getwindowname',item):wid=item;break
                except subprocess.CalledProcessError:pass
                if wid:break
                if proc.poll() is not None:raise RuntimeError(log.name+' exited early')
            if not wid:raise RuntimeError('No loaded capture window')
            xdo('windowmove',wid,0,0);xdo('windowsize',wid,3840,2400);xdo('windowfocus',wid)
            time.sleep(1)
            for boundary in spec.get('auto_resize_x',[]):
                xdo('mousemove',boundary,195);xdo('click','--repeat',2,'--delay',100,1)
                xdo('mousemove',3800,40);time.sleep(.3)
            screenshot(WORK/(name+'-initial.png'))
            # Change the splitter using coordinates on :92, never WSLg/Windows.
            xdo('mousemove',1900,1260);xdo('mousedown',1);xdo('mousemove',1900,spec.get('splitter',700));xdo('mouseup',1)
            time.sleep(.4)
            screenshot(WORK/(name+'-layout.png'))
            lines=tree_ocr(WORK/(name+'-layout.png'))
            # Find real protocol row in screenshot, then expand its subtree.
            for protocol in spec.get('expand',[]):
                lines=tree_ocr(WORK/(name+'-layout.png'))
                matches=[l for l in lines if protocol.lower() in l['text'].lower() and l['box'][0]<1900 and l['box'][1]>600]
                if not matches:
                    # Initial protocol roots are stable; use this only before
                    # any expansion, and only on this task-owned display.
                    initial={'Internet Protocol Version 4':804,'User Datagram Protocol':842,
                             'Transmission Control Protocol':842,'Internet Control Message Protocol':842,
                             'Domain Name System':880}
                    if protocol==spec.get('expand',[None])[0] and protocol in initial:
                        click(350,initial[protocol]);xdo('key','shift+Right');time.sleep(.5)
                        screenshot(WORK/(name+'-layout.png'));continue
                    print('NO PROTOCOL',name,protocol,flush=True);continue
                row=matches[0];x,y,w,h=row['box'];click(x+min(200,w//2),y+h//2)
                xdo('key','Right' if spec.get('shallow') else 'shift+Right');time.sleep(.5)
                screenshot(WORK/(name+'-layout.png'))
            for command,patterns in [('Left',spec.get('collapse',[])),('Right',spec.get('open',[]))]:
                for pattern in patterns:
                    lines=tree_ocr(WORK/(name+'-layout.png'))
                    found=[l for l in lines if re.search(pattern,l['text'],re.I) and l['box'][0]<1900 and l['box'][1]>700]
                    if found:
                        x,y,w,h=found[0]['box'];click(x+min(200,w//2),y+h//2);xdo('key',command);time.sleep(.3)
                        screenshot(WORK/(name+'-layout.png'))
            if spec.get('select'):
                lines=tree_ocr(WORK/(name+'-layout.png'))
                found=[l for l in lines if re.search(spec['select'],l['text'],re.I) and l['box'][0]<1900 and l['box'][1]>700]
                if found:
                    x,y,w,h=found[0]['box'];click(x+min(200,w//2),y+h//2);time.sleep(.3)
            screenshot(out)
            lines=ocr(out)
            (WORK/(name+'.ocr.json')).write_text(json.dumps(lines,ensure_ascii=False,indent=2))
            print('CAPTURED',name,flush=True)
        finally:
            proc.terminate()
            try:proc.wait(timeout=15)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--only',nargs='*');args=ap.parse_args()
    specs=json.loads((ROOT/'docs'/'evidence-hd-specs.json').read_text())
    xvfb=subprocess.Popen(['Xvfb',DISPLAY,'-screen','0','3840x2400x24','-nolisten','tcp'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        time.sleep(2)
        if xvfb.poll() is not None:
            raise RuntimeError('Task-owned Xvfb did not start; refusing to use another display')
        for spec in specs:
            if not args.only or spec['file'] in args.only:capture(spec)
    finally:xvfb.terminate();xvfb.wait(timeout=10)

if __name__=='__main__':main()

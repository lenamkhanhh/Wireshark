"""Build the teacher's submission structure only from existing evidence files."""
import argparse
from pathlib import Path
import zipfile

p=argparse.ArgumentParser()
p.add_argument('--captures',type=Path,required=True)
p.add_argument('--pdf',type=Path,required=True)
p.add_argument('--ids',nargs='+',required=True)
p.add_argument('--output',type=Path,default=Path('.'))
a=p.parse_args()
if not all(x.isdigit() for x in a.ids):p.error('IDs must contain digits only')
name='_'.join(a.ids)
files=[(a.captures/'dns_udp_tcp.pcapng','Package/dns_udp_tcp.pcapng'),
       (a.captures/'traceroute.pcapng','Package/traceroute.pcapng'),
       (a.pdf,f'{name}.pdf')]
for src,_ in files:
    if not src.is_file() or src.stat().st_size==0:p.error(f'Missing or empty: {src}')
if not a.pdf.read_bytes().startswith(b'%PDF-'):p.error('Report is not a PDF')
a.output.mkdir(parents=True,exist_ok=True)
target=a.output/f'{name}.zip'
with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
    for src,dest in files:z.write(src,f'{name}/{dest}')
print(f'Created {target.resolve()}. Contents still require human evidence review.')

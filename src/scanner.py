"""Offline academic proof of concept: PDF QR extraction and explainable heuristic triage.
Does not open URLs or make network requests. Scores are not calibrated phishing probabilities.
"""
from __future__ import annotations
import argparse,hashlib,html,json,re,time
from pathlib import Path
from urllib.parse import urlsplit, unquote
import cv2,fitz,numpy as np

MAX_BYTES=8_000_000
MAX_PAGES=12


def assess_url(payload):
    issues=[]; score=0
    try:
        u=urlsplit(payload.strip()); host=(u.hostname or '').lower()

        # Reject non-numeric ports and ports outside the valid range.
        _ = u.port

        if u.scheme not in ('http','https') or not host:
            return {
                'score':0,
                'risk':'REVIEW',
                'action':'HOLD FOR MANUAL REVIEW',
                'reasons':['QR payload is not a recognised HTTP(S) URL']
            }

        if u.scheme=='http':
            score+=2
            issues.append('Unencrypted HTTP destination')

        if u.username or u.password:
            score+=4
            issues.append('URL contains userinfo before host')

        if host.startswith('xn--') or '.xn--' in host:
            score+=2
            issues.append('Internationalised punycode hostname')

        if re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}',host):
            score+=2
            issues.append('Direct IPv4 address instead of domain')

        if len(host)>48 or len(host.split('.'))>=5:
            score+=1
            issues.append('Long or deeply nested hostname')

        if '@' in unquote(u.path):
            score+=1
            issues.append('Encoded or embedded @ symbol in path')

        if re.search(
            r'(?i)(verify|password|sign[ -]?in|login|account)',
            unquote(u.path+' '+u.query)
        ):
            score+=1
            issues.append(
                'Sensitive-account terminology in URL path or query'
            )

        if len(payload)>180:
            score+=1
            issues.append('Unusually long URL')

        if host.endswith('.example') or host in (
            'example.com','example.org','example.net'
        ):
            issues.append(
                'Reserved demonstration domain; not evidence of real-world safety'
            )

        if score>=4:
            risk,action='HIGH','QUARANTINE (PROPOSED)'
        elif score>=2:
            risk,action='REVIEW','HOLD FOR MANUAL REVIEW'
        else:
            risk,action=(
                'LOW',
                'RELEASE CANDIDATE — HUMAN/POLICY APPROVAL REQUIRED'
            )

        if not issues:
            issues=[
                'No configured heuristic flags; does not establish that destination is safe'
            ]

        return {
            'score':score,
            'risk':risk,
            'action':action,
            'reasons':issues
        }

    except ValueError:
        return {
            'score':0,
            'risk':'REVIEW',
            'action':'HOLD FOR MANUAL REVIEW',
            'reasons':['Malformed URL']
        }


def scan_pdf_bytes(data,filename='attachment.pdf'):
    if len(data)>MAX_BYTES:
        raise ValueError('PDF exceeds 8 MB prototype limit')

    started=time.perf_counter()
    digest=hashlib.sha256(data).hexdigest()

    try:
        doc=fitz.open(stream=data,filetype='pdf')
    except Exception as e:
        raise ValueError('Invalid or unreadable PDF') from e

    if doc.needs_pass:
        raise ValueError('Encrypted PDF unsupported by MVP')

    if len(doc)>MAX_PAGES:
        raise ValueError('PDF exceeds 12-page prototype limit')

    output=[]
    detector=cv2.QRCodeDetector()

    for page_no,page in enumerate(doc,1):
        pix=page.get_pixmap(
            matrix=fitz.Matrix(2,2),
            alpha=False
        )
        arr=np.frombuffer(
            pix.samples,dtype=np.uint8
        ).reshape(pix.height,pix.width,pix.n)

        gray=(
            cv2.cvtColor(arr,cv2.COLOR_RGB2GRAY)
            if pix.n==3
            else cv2.cvtColor(arr,cv2.COLOR_RGBA2GRAY)
        )

        payloads=[]

        try:
            ok,values,_,_=detector.detectAndDecodeMulti(gray)
            if ok:
                payloads += [x for x in values if x]
        except cv2.error:
            pass

        if not payloads:
            try:
                value,_,_=detector.detectAndDecode(gray)
                if value:
                    payloads.append(value)
            except cv2.error:
                pass

        # Tiled fallback helps find side-by-side QR codes.
        h,w=gray.shape[:2]

        for y0,y1,x0,x1 in [
            (0,h//2,0,w//2),
            (0,h//2,w//2,w),
            (h//2,h,0,w//2),
            (h//2,h,w//2,w)
        ]:
            try:
                value,_,_=detector.detectAndDecode(
                    gray[y0:y1,x0:x1]
                )
                if value:
                    payloads.append(value)
            except cv2.error:
                pass

        for value in dict.fromkeys(payloads):
            output.append({
                'page':page_no,
                'payload':value,
                'assessment':assess_url(value)
            })

    doc.close()

    return {
        'filename':Path(filename).name,
        'sha256':digest,
        'pages':page_no if len(data) else 0,
        'qr_count':len(output),
        'findings':output,
        'elapsed_ms':round(
            (time.perf_counter()-started)*1000,1
        ),
        'mode':'OFFLINE STATIC PROTOTYPE — NO URLS VISITED',
        'limitations':[
            'A missing QR finding is not proof of a safe PDF',
            'Risk labels are heuristic and unvalidated against real phishing campaigns',
            'Email connectors, dynamic sandbox and policy enforcement are not implemented'
        ]
    }


def make_html(report):
    esc=lambda x:html.escape(str(x),quote=True)

    rows=''.join(
        f'<tr><td>{f["page"]}</td>'
        f'<td><code>{esc(f["payload"])}</code></td>'
        f'<td>{f["assessment"]["risk"]}</td>'
        f'<td>{esc(f["assessment"]["action"])}</td>'
        f'<td>{esc("; ".join(f["assessment"]["reasons"]))}</td></tr>'
        for f in report['findings']
    )

    return f'''<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>MIS5203 offline PDF scan</title>
<style>
body{{font:16px system-ui;max-width:1100px;margin:3rem auto;padding:0 1rem;color:#243044}}
h1{{color:#173a54}}
.warning{{background:#fff2d7;padding:1rem;border-left:5px solid #d18a15}}
table{{width:100%;border-collapse:collapse;margin-top:1rem}}
td,th{{border:1px solid #cbd4e0;padding:10px;text-align:left;vertical-align:top;word-break:break-word}}
th{{background:#eaf0f5}}
code{{font-size:13px}}
small{{color:#586b7c}}
</style>
<h1>PDF QR Risk Triage — Proof of Concept</h1>
<p class="warning"><strong>OFFLINE DEMONSTRATION ONLY.</strong>
No web destinations were visited. Ratings are not validated phishing detection predictions.
No enterprise enforcement performed.</p>
<p><strong>File:</strong> {esc(report['filename'])}<br>
<strong>SHA-256:</strong> <code>{esc(report['sha256'])}</code><br>
<strong>Pages:</strong> {report['pages']} ·
<strong>Detected QR payloads:</strong> {report['qr_count']} ·
<strong>Elapsed:</strong> {report['elapsed_ms']} ms</p>
<table>
<thead>
<tr><th>Page</th><th>QR payload</th><th>Risk</th>
<th>Proposed action</th><th>Explanation</th></tr>
</thead>
<tbody>
{rows if rows else '<tr><td colspan="5">No decodable QR detected; PDF status remains unverified.</td></tr>'}
</tbody>
</table>
<p><small>Output generated locally from a test PDF using PyMuPDF,
OpenCV and deterministic rules.</small></p>
</html>'''


def main():
    p=argparse.ArgumentParser()
    p.add_argument('pdf')
    p.add_argument('--output',default='results/scan.json')
    a=p.parse_args()

    report=scan_pdf_bytes(
        Path(a.pdf).read_bytes(),a.pdf
    )

    dst=Path(a.output)
    dst.parent.mkdir(parents=True,exist_ok=True)

    dst.write_text(
        json.dumps(report,indent=2),
        encoding='utf8'
    )

    dst.with_suffix('.html').write_text(
        make_html(report),
        encoding='utf8'
    )

    print(json.dumps({
        'qr_count':report['qr_count'],
        'elapsed_ms':report['elapsed_ms'],
        'json':str(dst),
        'html':str(dst.with_suffix('.html'))
    }))


if __name__=='__main__':
    main()
import io,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import fitz,qrcode
from scanner import assess_url,scan_pdf_bytes,make_html

def pdf_with_qr(urls,rotation=0):
    doc=fitz.open();page=doc.new_page(width=595,height=842)
    for i,url in enumerate(urls):
        b=io.BytesIO();qrcode.make(url).save(b,format='PNG')
        x=55+(i%2)*265;y=60+(i//2)*270
        page.insert_image(fitz.Rect(x,y,x+200,y+200),stream=b.getvalue(),rotate=rotation)
    out=doc.tobytes();doc.close();return out
class ScannerTests(unittest.TestCase):
    def test_single_https(self):
        r=scan_pdf_bytes(pdf_with_qr(['https://example.org/guide']))
        self.assertEqual(r['qr_count'],1);self.assertEqual(r['findings'][0]['assessment']['risk'],'LOW')
    def test_http_review(self):self.assertEqual(assess_url('http://example.org/notice')['risk'],'REVIEW')
    def test_userinfo_high(self):self.assertEqual(assess_url('http://admin@example.org/login')['risk'],'HIGH')
    def test_multiple(self):
        r=scan_pdf_bytes(pdf_with_qr(['https://example.org/one','http://example.org/two']))
        self.assertEqual(r['qr_count'],2)
    def test_rotated(self):
        r=scan_pdf_bytes(pdf_with_qr(['https://example.net/rotated'],90))
        self.assertEqual(r['qr_count'],1)
    def test_no_qr(self):
        doc=fitz.open();doc.new_page();b=doc.tobytes();doc.close()
        self.assertEqual(scan_pdf_bytes(b)['qr_count'],0)
    def test_invalid_pdf(self):
        with self.assertRaises(ValueError):scan_pdf_bytes(b'not a pdf')
    def test_invalid_payload(self):self.assertEqual(assess_url('HELLO QR')['risk'],'REVIEW')
    def test_oversize(self):
        with self.assertRaises(ValueError):scan_pdf_bytes(b'a'*8_000_001)
    def test_html_escape(self):
        r={'filename':'<script>','sha256':'abc','pages':1,'qr_count':0,'elapsed_ms':1,'findings':[]}
        self.assertIn('&lt;script&gt;',make_html(r))
        self.assertNotIn('<script>',make_html(r))
if __name__=='__main__':unittest.main()

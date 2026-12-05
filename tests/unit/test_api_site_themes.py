"""Portable rendering/selection regressions; no Linux installation acceptance."""
import hashlib
from html.parser import HTMLParser
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from urllib.parse import urlsplit
from xml.etree import ElementTree

ROOT=Path(__file__).resolve().parents[2]
s=importlib.util.spec_from_file_location('api_site_themes',ROOT/'scripts/lib/api_site_themes.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
TMP=ROOT/'tests/.tmp';TMP.mkdir(exist_ok=True)


class Links(HTMLParser):
    def __init__(self):super().__init__();self.links=[];self.forms=0
    def handle_starttag(self,tag,attrs):
        values=dict(attrs)
        if tag=='form':self.forms+=1
        for key in ('src','href'):
            if key in values:self.links.append(values[key])


class ApiSites(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=TMP);self.addCleanup(self.tmp.cleanup)
        self.folder=Path(self.tmp.name);self.site=self.folder/'site';self.config=self.folder/'config.json'
        self.original={'node':{'retained':'synthetic-value'},'web_identity':{'previous_field':'keep'}}
        self.config.write_text(json.dumps(self.original),encoding='utf-8')

    def render(self,theme='cloud-storage-api',brand='Object Harbor'):
        return m.render(theme,brand,'docs.example.test',self.site,self.config)

    def test_exact_owner_catalog_ids_render_complete_local_sites_and_save_selection(self):
        expected={'video-platform-api','cloud-storage-api','live-stream-api','video-processing-api','audio-podcast-api',
            'image-delivery-api','software-delivery-api','dataset-delivery-api','backup-archive-api','digital-assets-api'}
        self.assertEqual(set(m.THEMES),expected)
        for theme in sorted(expected):
            with self.subTest(theme=theme):
                result=self.render(theme);config=json.loads(self.config.read_text(encoding='utf-8'))
                self.assertEqual(result['theme'],theme);self.assertEqual(config['web_identity']['theme'],theme)
                self.assertEqual(config['node'],self.original['node']);self.assertEqual(config['web_identity']['previous_field'],'keep')
                self.assertEqual(config['web_identity']['image_source'],'local-svg')
                for filename,_ in m.PAGES:
                    text=(self.site/filename).read_text(encoding='utf-8');links=Links();links.feed(text)
                    self.assertIn(m.THEMES[theme]['title'],text);self.assertIn(m.NOTE,text)
                    self.assertNotIn('mailto:',text);self.assertEqual(links.forms,0)
                    for link in links.links:
                        parsed=urlsplit(link)
                        self.assertFalse(parsed.scheme,link)
                        if parsed.path:self.assertTrue((self.site/parsed.path).is_file(),link)
                for image in ('hero.svg','detail.svg'):ElementTree.parse(self.site/'assets/img'/image)
                self.assertEqual(len(ElementTree.parse(self.site/'sitemap.xml').getroot()),4)

    def test_repeated_generation_is_deterministic_and_update_keeps_foreign_files(self):
        self.render();sentinel=self.site/'owner-note.txt';sentinel.write_text('keep',encoding='utf-8')
        files=lambda:{str(p.relative_to(self.site)):hashlib.sha256(p.read_bytes()).hexdigest() for p in self.site.rglob('*') if p.is_file()}
        before=files();config=self.config.read_bytes();self.render()
        self.assertEqual(files(),before);self.assertEqual(self.config.read_bytes(),config)
        self.render('digital-assets-api');self.assertEqual(sentinel.read_text(),'keep')
        self.assertEqual(json.loads(self.config.read_bytes())['web_identity']['theme'],'digital-assets-api')
        self.assertIn('model.glb',(self.site/'index.html').read_text(encoding='utf-8'))

    def test_brand_is_escaped_in_html_and_svg_and_does_not_create_markup(self):
        self.render(brand='<script>alert("example")</script> & Brand')
        for filename,_ in m.PAGES:
            body=(self.site/filename).read_text(encoding='utf-8')
            self.assertNotIn('<script>alert(',body);self.assertIn('&lt;script&gt;',body)
        ElementTree.parse(self.site/'assets/img/hero.svg')

    def test_invalid_theme_domain_or_name_refuses_before_creating_output(self):
        for theme,brand,domain in (('missing-api','Brand','docs.example.test'),('cloud-storage-api','Brand','https://bad/'),('cloud-storage-api','','docs.example.test')):
            with self.assertRaises(ValueError):m.render(theme,brand,domain,self.site,self.config)
            self.assertFalse(self.site.exists())
        self.assertEqual(json.loads(self.config.read_bytes()),self.original)

    def test_invalid_saved_state_refuses_before_creating_site_output(self):
        for payload in (b'null',b'[]',b'{"web_identity": []}',b'{"web_identity": null}',b'{'):
            with self.subTest(payloadKind=payload[:20]):
                self.config.write_bytes(payload)
                error=None
                try:self.render()
                except Exception as caught:error=caught
                self.assertFalse(self.site.exists(),'invalid stored state created site output')
                self.assertEqual(self.config.read_bytes(),payload)
                self.assertIsInstance(error,ValueError)

    def test_refused_update_preserves_site_and_stored_state(self):
        for payload in (b'null',b'[]',b'{"web_identity": []}',b'{"web_identity": null}'):
            with self.subTest(payloadKind=payload[:20]):
                self.config.write_text(json.dumps(self.original),encoding='utf-8')
                self.render()
                (self.site/'owner-note.txt').write_text('keep',encoding='utf-8')
                self.config.write_bytes(payload)
                before={str(path.relative_to(self.site)):path.read_bytes() for path in self.site.rglob('*') if path.is_file()}
                error=None
                try:self.render('digital-assets-api')
                except Exception as caught:error=caught
                after={str(path.relative_to(self.site)):path.read_bytes() for path in self.site.rglob('*') if path.is_file()}
                self.assertEqual(after,before,'refused update changed existing site')
                self.assertEqual(self.config.read_bytes(),payload)
                self.assertIsInstance(error,ValueError)

    def test_all_topics_have_subject_specific_models_and_documentation_examples(self):
        outputs=[]
        for theme,topic in m.THEMES.items():
            self.render(theme);body=(self.site/'services.html').read_text(encoding='utf-8')
            self.assertIn(topic['endpoint'],body);self.assertIn('Example request',body);self.assertIn('Example response',body)
            outputs.append(hashlib.sha256((self.site/'assets/img/hero.svg').read_bytes()).hexdigest())
        self.assertEqual(len(set(outputs)),10)




if __name__=='__main__':unittest.main(verbosity=2)

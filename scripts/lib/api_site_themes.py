"""Deterministic, local-asset API documentation themes for the normal installer.

These are illustrative static references, not API implementations. No network
client, photo provider, customer form, credential or service control is involved.
"""
from __future__ import annotations

import html
import json
import os
from pathlib import Path
import re
import stat
import tempfile


THEMES = {
    'video-platform-api': dict(title='Video library API', heading='Your library.\nOne clear publishing model.',
        summary='Follow a video from source file to processing job and publication record.', kind='video',
        object='library/launch-film.mov', method='POST', endpoint='/v1/videos',
        request={'source': 'launch-film.mov', 'title': 'Launch film'}, response={'id': 'video_example', 'status': 'processing'},
        features=[('Source uploads', 'Describe an original video and follow its processing state.'), ('Library transfers', 'Map an existing library to a destination and track each item.'), ('Publications', 'Keep publication metadata and destination status beside the source.')],
        uses=['Import a collection of original films.', 'Review processing before publication.', 'Compare source and destination records.'],
        labels=['Source file', 'Processing job', 'Publication']),
    'cloud-storage-api': dict(title='Cloud objects API', heading='One file.\nEvery part accounted for.',
        summary='Model large uploads, object paths and transfers with a manifest you can inspect.', kind='objects',
        object='research/field-recording.bin', method='POST', endpoint='/v1/uploads',
        request={'path': 'research/field-recording.bin', 'parts': 4}, response={'id': 'upload_example', 'parts': ['part_a', 'part_b', 'part_c', 'part_d']},
        features=[('Multipart uploads', 'Identify each part, its order and its checksum before completion.'), ('Objects and directories', 'Describe file paths, downloads and directory synchronisation.'), ('Transfers and links', 'Represent a transfer between stores or a temporary download link.')],
        uses=['Resume a large upload from its last part.', 'Compare two directory manifests.', 'Describe a time-limited download.'],
        labels=['Upload parts', 'Object manifest', 'Download link']),
    'live-stream-api': dict(title='Live relay API', heading='A stream is a timeline.\nMake every segment visible.',
        summary='Describe an incoming stream, its destinations and the recording left behind.', kind='stream',
        object='events/studio-session', method='POST', endpoint='/v1/streams',
        request={'name': 'Studio session', 'record': True}, response={'id': 'stream_example', 'status': 'idle'},
        features=[('Stream inputs', 'Define the input and distinguish idle, live and ended states.'), ('Destinations', 'Associate an outgoing destination with a stream record.'), ('Recordings', 'Link the completed recording to its source session.')],
        uses=['Prepare a scheduled studio session.', 'Review destination states together.', 'Find the recording after an event.'],
        labels=['Input', 'Segments', 'Recording']),
    'video-processing-api': dict(title='Video renditions API', heading='One original.\nA deliberate set of renditions.',
        summary='Describe processing jobs, output sizes and previews without losing the source relationship.', kind='renditions',
        object='originals/interview.mov', method='POST', endpoint='/v1/jobs',
        request={'source': 'video_example', 'outputs': ['1080p', '720p', 'preview']}, response={'id': 'job_example', 'status': 'queued'},
        features=[('Processing jobs', 'Connect an original file to a set of requested outputs.'), ('Renditions', 'Describe quality, dimensions and format for each output.'), ('Previews and delivery', 'Reference a preview and the files produced by a job.')],
        uses=['Prepare several viewing qualities.', 'Review the outputs of a completed job.', 'Keep a preview attached to the original.'],
        labels=['Original', 'Renditions', 'Preview']),
    'audio-podcast-api': dict(title='Audio library API', heading='An episode starts\nwith one good source.',
        summary='Keep audio files, episode metadata and distribution records in one understandable model.', kind='audio',
        object='episodes/studio-notes.wav', method='POST', endpoint='/v1/episodes',
        request={'title': 'Studio notes', 'source': 'audio_example'}, response={'id': 'episode_example', 'status': 'draft'},
        features=[('Audio sources', 'Describe an uploaded recording and its playback file.'), ('Episodes', 'Organise titles, descriptions and an archive of releases.'), ('Distribution', 'Represent the destination of an episode without duplicating its source record.')],
        uses=['Prepare a new podcast episode.', 'Find an archived recording.', 'Review release metadata before distribution.'],
        labels=['Recording', 'Episode', 'Playback']),
    'image-delivery-api': dict(title='Image variants API', heading='Keep the original.\nAsk for the right image.',
        summary='Describe sizes, formats and delivery parameters as variants of one source image.', kind='images',
        object='images/collection-cover.tiff', method='GET', endpoint='/v1/images/image_example/variants',
        request=None, response={'id': 'image_example', 'variants': [{'width': 640, 'format': 'webp'}, {'width': 320, 'format': 'avif'}]},
        features=[('Original images', 'Retain the source dimensions and file metadata.'), ('Transformations', 'Name a size and format for a derived image.'), ('Delivery parameters', 'Express the requested variant in a predictable reference.')],
        uses=['Prepare a collection thumbnail.', 'Request a smaller image for a mobile screen.', 'Review derivatives beside their original.'],
        labels=['Original', 'Sizes', 'Formats']),
    'software-delivery-api': dict(title='Release artifacts API', heading='A release is more\nthan a download link.',
        summary='Describe versions, checksums and downloadable artifacts in an explicit release manifest.', kind='release',
        object='releases/desktop-client', method='GET', endpoint='/v1/releases/release_example',
        request=None, response={'id': 'release_example', 'version': '2.4.0', 'artifacts': ['desktop.zip', 'checksums.txt']},
        features=[('Version catalogue', 'Connect a release version to its published artifacts.'), ('Integrity manifests', 'Keep checksums and file metadata alongside a build.'), ('Resumable downloads', 'Describe ranged downloads and the version a client should request.')],
        uses=['Review the files in a release.', 'Compare two update manifests.', 'Locate the checksum for a downloaded package.'],
        labels=['Version', 'Artifacts', 'Checksums']),
    'dataset-delivery-api': dict(title='Dataset registry API', heading='A dataset,\nwith its parts in view.',
        summary='Describe dataset versions, shards and model artifacts before selecting files to download.', kind='dataset',
        object='datasets/field-observations', method='GET', endpoint='/v1/datasets/dataset_example/manifest',
        request=None, response={'id': 'dataset_example', 'version': 'v3', 'shards': ['part-000.parquet', 'part-001.parquet']},
        features=[('Versioned datasets', 'Identify a particular version rather than an ambiguous latest file.'), ('Shards and manifests', 'List the parts, their formats and their relationships.'), ('Selected artifacts', 'Describe a chosen subset, model weights or accompanying material.')],
        uses=['Inspect a dataset before downloading.', 'Select the shards needed by a job.', 'Track the version of a model artifact.'],
        labels=['Version', 'Shards', 'Selection']),
    'backup-archive-api': dict(title='Archive catalog API', heading='Keep a clear record\nof every archive version.',
        summary='Describe archive versions, integrity metadata and a selected download for restoration.', kind='archive',
        object='archives/project-records', method='GET', endpoint='/v1/archives/archive_example/versions',
        request=None, response={'id': 'archive_example', 'versions': ['version_a', 'version_b', 'version_c']},
        features=[('Archive intake', 'Describe a full archive or an incremental addition.'), ('Version catalogue', 'Keep an explicit reference to each available version.'), ('Integrity and retrieval', 'Associate verification metadata with a selected download.')],
        uses=['Find a particular archive version.', 'Review the files described by a manifest.', 'Select a copy for a restoration workflow.'],
        labels=['Archive', 'Versions', 'Selected copy']),
    'digital-assets-api': dict(title='Digital assets API', heading='An asset includes\nits dependencies.',
        summary='Describe models, textures and resource bundles as a connected, versioned collection.', kind='assets',
        object='assets/studio-object', method='GET', endpoint='/v1/assets/asset_example/manifest',
        request=None, response={'id': 'asset_example', 'version': 'v2', 'files': ['model.glb', 'surface.webp', 'preview.png']},
        features=[('Asset versions', 'Identify a model or resource bundle and its revision.'), ('Previews', 'Reference a lightweight representation beside the original files.'), ('Dependencies', 'Keep textures, materials and supporting files in the manifest.')],
        uses=['Inspect a model and its textures.', 'Choose the version required by a project.', 'List the dependencies of a resource bundle.'],
        labels=['Model', 'Dependencies', 'Bundle']),
}

PAGES = [('index.html', 'Overview'), ('about.html', 'Concepts'), ('services.html', 'Reference'), ('contact.html', 'Examples')]
NOTE = 'Documentation preview. All requests and responses are illustrative.'


def esc(value):
    return html.escape(str(value), quote=True)


def json_example(value):
    return json.dumps(value, ensure_ascii=False, indent=2)


def illustration(topic, *, detail=False):
    """Subject-specific SVG diagrams, with no external image/font dependency."""
    kind=topic['kind'];drawing=[]
    def rect(x,y,w,h,fill='#E4EDF6',radius=10):
        return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius}" fill="{fill}"/>'
    def text(x,y,value,size=20,color='#17364A'):
        return f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}">{esc(value)}</text>'
    def line(x1,y1,x2,y2):
        return f'<path d="M{x1} {y1}L{x2} {y2}" stroke="#15766F" stroke-width="3" fill="none"/>'
    if kind=='audio':
        for i in range(50):
            h=20+(i*37%120);drawing.append(rect(66+i*14,264-h/2,7,h,'#15766F',3))
        drawing.extend([text(64,365,'studio-notes.wav'),text(64,402,'source → episode → playback',18)])
    elif kind=='assets':
        drawing.append('<path d="M180 190L330 130L480 220L435 350L260 370Z M180 190L435 350 M330 130L260 370 M480 220L260 370 M180 190L480 220 M330 130L435 350" fill="none" stroke="#245FA8" stroke-width="3"/>')
        for i,label in enumerate(('model.glb','surface.webp','preview.png')):
            y=188+i*78;drawing.extend([line(480,260,560,y+22),rect(560,y,230,46),text(578,y+30,label,18)])
    elif kind in ('renditions','images'):
        drawing.extend([rect(65,190,240,170,'#245FA8'),text(89,285,'original',28,'#FFFFFF')])
        for i,label in enumerate(('1080p','720p','preview') if kind=='renditions' else ('640 · webp','320 · avif','160 · webp')):
            y=138+i*100;drawing.extend([line(305,275,480,y+30),rect(480,y,300,64),text(505,y+41,label,24)])
    elif kind=='stream':
        drawing.extend([line(75,260,790,260),text(72,195,'input',24),text(666,195,'recording',24)])
        for i in range(8):
            x=80+i*88;drawing.extend([rect(x,235,66,50,'#15766F'),text(x+14,325,f's{i+1}',18)])
    elif kind=='video':
        for i in range(5):
            x=66+i*148;drawing.extend([rect(x,183,130,132,'#E4EDF6',4),rect(x+14,197,102,100,'#245FA8',2),text(x+30,350,f'frame {i+1}',16)])
        drawing.append(text(66,405,'source.mov → processing → publication',20))
    elif kind=='archive':
        drawing.append(line(125,155,125,395))
        for i,label in enumerate(('version_a','version_b','version_c')):
            y=150+i*90;drawing.extend([f'<circle cx="125" cy="{y+22}" r="10" fill="#15766F"/>',rect(170,y,590,54),text(195,y+35,label,22)])
    elif kind=='release':
        drawing.extend([rect(70,160,690,68,'#245FA8'),text(92,204,'release_example · 2.4.0',26,'#FFFFFF')])
        for i,label in enumerate(('desktop.zip','checksums.txt')):
            y=260+i*72;drawing.extend([rect(70,y,690,52),text(94,y+34,label,22),text(570,y+33,'artifact',16)])
    else:
        labels=('part-000','part-001','part-002','part-003') if kind=='dataset' else ('part_a','part_b','part_c','part_d')
        for i,label in enumerate(labels):
            x=70+i*184;drawing.extend([rect(x,185,160,104,'#E4EDF6'),text(x+18,245,label,22),line(x+80,289,440,355)])
        drawing.extend([rect(70,355,712,68,'#15766F'),text(94,399,'version manifest' if kind=='dataset' else 'complete object',26,'#FFFFFF')])
    title='Example '+topic['title']+' manifest'
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="860" height="500" viewBox="0 0 860 500" role="img" aria-labelledby="title">
<title id="title">{esc(title)}</title><rect width="860" height="500" rx="18" fill="#F5F8FC"/>
<g font-family="Verdana, sans-serif">{text(48,52,'EXAMPLE MANIFEST',14,'#15766F')}{text(48,92,topic['object'],23)}
<path d="M48 120H812" stroke="#B9CBDC"/>{''.join(drawing)}{text(48,467,'Illustrative data · '+('object relationships' if detail else 'API model'),15)}</g></svg>'''


CSS = '''
:root{--canvas:#F5F8FC;--ink:#17364A;--primary:#245FA8;--transfer:#15766F;--surface:#E4EDF6;--rule:#B9CBDC}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:24px}body{margin:0;background:var(--canvas);color:var(--ink);font:16px/1.65 Verdana,sans-serif}a{color:var(--primary);text-underline-offset:4px}a:hover{color:var(--transfer)}a:focus-visible,button:focus-visible,[tabindex]:focus-visible{outline:3px solid var(--primary);outline-offset:5px}img{display:block;max-width:100%;height:auto}button{font:inherit}h1,h2,h3,p{margin:0}h1,h2,h3{font-family:Bahnschrift,'Arial Narrow',sans-serif;line-height:1.08;letter-spacing:-.025em}h1{font-size:clamp(34px,4.3vw,60px);font-weight:600;max-width:830px}h2{font-size:clamp(28px,3vw,38px)}h3{font-size:23px}p{max-width:70ch}code,pre,.utility{font-family:'Cascadia Mono',Consolas,monospace}.wrap{max-width:1240px;margin:auto;padding-inline:clamp(20px,5vw,64px)}.skip{position:absolute;top:-100px;left:20px;z-index:2;background:white;padding:10px}.skip:focus{top:12px}.header{display:flex;align-items:center;justify-content:space-between;gap:24px;padding-block:26px;border-bottom:1px solid var(--rule)}.brand{display:flex;align-items:center;gap:12px;text-decoration:none;color:var(--ink);font-family:Bahnschrift,sans-serif;font-size:21px;font-weight:600;min-width:0}.brand-name{overflow-wrap:anywhere}.brand-mark{display:grid;place-items:center;flex:none;width:38px;height:38px;border:2px solid var(--transfer);border-radius:8px;font-size:16px}.nav{display:flex;flex-wrap:wrap;gap:12px 24px;font-size:14px}.nav a{text-decoration:none;padding-block:5px}.nav a[aria-current=page]{color:var(--ink);border-bottom:2px solid var(--transfer)}.eyebrow{display:block;font:12px/1.5 'Cascadia Mono',Consolas,monospace;letter-spacing:.08em;text-transform:uppercase;color:var(--transfer);margin-bottom:20px}.hero{padding-block:58px 38px}.hero h1{margin-bottom:24px}.lead{font-size:18px;line-height:1.75;max-width:65ch}.hero-links{display:flex;flex-wrap:wrap;gap:16px 30px;margin-top:25px}.hero-links a{font-size:14px;font-weight:bold}.manifest-layout{display:grid;grid-template-columns:1.12fr 1fr;gap:32px;align-items:start;padding-block:18px 62px}.manifest-layout>*{min-width:0}.figure{margin:0;border:1px solid var(--rule);border-radius:16px;background:white;overflow:hidden}.figure img{width:100%}.figure figcaption{padding:18px 24px;font-size:13px;border-top:1px solid var(--rule)}.legend{display:flex;gap:12px 24px;flex-wrap:wrap;margin-top:16px;font:12px/1.6 'Cascadia Mono',Consolas,monospace}.legend span::before{content:'·';color:var(--transfer);margin-right:8px}.code-panel{border:1px solid var(--rule);border-radius:14px;overflow:hidden;background:white}.code-label{display:flex;align-items:center;justify-content:space-between;padding:15px 20px;background:var(--surface);font-size:12px}.code-label strong{font-family:'Cascadia Mono',Consolas,monospace;font-weight:normal}.copy{border:1px solid var(--rule);border-radius:5px;padding:2px 8px;background:white;color:var(--ink);font-size:12px;cursor:pointer}.copy[hidden]{display:none}.code-scroll{overflow:auto;max-width:100%;padding:20px}pre{margin:0;font-size:13px;line-height:1.75;tab-size:2}pre .method{color:var(--transfer)}.response{border-top:1px solid var(--rule)}.note{font-size:12px;line-height:1.7;color:var(--ink);margin-top:14px}.section{border-top:1px solid var(--rule);padding-block:42px 54px}.section-heading{display:flex;justify-content:space-between;align-items:baseline;gap:24px;margin-bottom:32px}.section-heading p{font-size:13px;max-width:43ch}.concepts{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:36px;margin:0}.concepts dt{font-family:Bahnschrift,sans-serif;font-size:23px;line-height:1.2;margin-bottom:12px}.concepts dd{margin:0;font-size:14px;line-height:1.8}.uses{list-style:none;padding:0;margin:0;display:grid;gap:0}.uses li{padding:17px 0;border-bottom:1px solid var(--rule);font-size:16px}.uses li::before{content:'→';color:var(--transfer);margin-right:16px}.article{max-width:850px;padding-block:16px 60px}.article h2{margin-block:36px 20px}.article p{margin-block:16px}.article .concepts{grid-template-columns:1fr;gap:24px;margin-block:30px}.endpoint{display:flex;gap:14px;flex-wrap:wrap;padding:16px 20px;background:var(--surface);border-radius:10px;font-size:14px;overflow-wrap:anywhere}.endpoint strong{color:var(--transfer)}.footer{padding-block:28px 40px;border-top:1px solid var(--rule);display:flex;justify-content:space-between;gap:20px;flex-wrap:wrap;font-size:12px}.footer p{max-width:63ch}.footer a{color:var(--ink)}.status{font-size:12px;margin:8px 20px;color:var(--transfer)}
@media(max-width:820px){.header{align-items:flex-start;flex-direction:column;gap:16px}.manifest-layout{grid-template-columns:1fr;gap:28px}.hero{padding-top:38px}.concepts{grid-template-columns:1fr;gap:28px}.section-heading{display:block}.section-heading p{margin-top:16px}.nav{gap:10px 24px}.manifest-layout{padding-bottom:40px}}
@media(max-width:380px){.nav{font-size:13px;gap:8px 18px}.lead{font-size:16px}.code-scroll{padding:16px}.wrap{padding-inline:18px}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*,*::before,*::after{animation:none!important;transition:none!important}}
'''

JS = '''document.querySelectorAll('[data-copy]').forEach(button=>{if(!navigator.clipboard)return;button.hidden=false;button.addEventListener('click',async()=>{const code=document.getElementById(button.dataset.copy);const status=button.closest('.code-panel').querySelector('[role=status]');try{await navigator.clipboard.writeText(code.textContent);status.textContent='Example copied.'}catch{status.textContent='Select the example text to copy.'}})});'''


def code_panel(topic):
    request=topic['method']+' '+topic['endpoint']
    if topic['request'] is not None:request+='\n\n'+json_example(topic['request'])
    return f'''<div class="code-panel" id="example"><div class="code-label"><strong>Example request</strong><button class="copy" data-copy="request-code" hidden>Copy example</button></div><div class="code-scroll" tabindex="0" aria-label="Example request, horizontally scrollable"><pre id="request-code">{esc(request)}</pre></div><div class="code-label response"><strong>Example response</strong></div><div class="code-scroll" tabindex="0" aria-label="Example response, horizontally scrollable"><pre>{esc(json_example(topic['response']))}</pre></div><p class="status" role="status" aria-live="polite"></p></div>'''


def concepts(topic):
    return '<dl class="concepts">'+''.join(f'<div><dt>{esc(name)}</dt><dd>{esc(description)}</dd></div>' for name,description in topic['features'])+'</dl>'


def uses(topic):
    return '<ul class="uses">'+''.join(f'<li>{esc(value)}</li>' for value in topic['uses'])+'</ul>'


def page(topic,brand,domain,filename,title,body):
    letters=''.join(word[0] for word in brand.split()[:2]) or 'API'
    nav=''.join(f'<a href="{href}"'+(' aria-current="page"' if href==filename else '')+f'>{label}</a>' for href,label in PAGES)
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{esc(title)} · {esc(brand)}</title><meta name="description" content="{esc(topic['summary'])}"><link rel="icon" href="favicon.svg" type="image/svg+xml"><link rel="stylesheet" href="assets/style.css"></head>
<body><a class="skip" href="#main">Skip to content</a><div class="wrap"><header class="header"><a class="brand" href="index.html"><span class="brand-mark" aria-hidden="true">{esc(letters[:2].upper())}</span><span class="brand-name">{esc(brand)}</span></a><nav class="nav" aria-label="Main navigation">{nav}</nav></header><main id="main">{body}</main><footer class="footer"><p>{esc(NOTE)}</p><a href="services.html">{esc(topic['title'])} · {esc(domain)}</a></footer></div><script src="assets/site.js" defer></script></body></html>'''


def _atomic(path,data,mode=0o644):
    if path.is_symlink():raise ValueError('API_SITE_SYMLINK_TARGET_REFUSED')
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as stream:
        temporary=Path(stream.name);stream.write(data);stream.flush();os.fsync(stream.fileno())
    try:
        temporary.chmod(mode);temporary.replace(path)
    finally:
        if temporary.exists():temporary.unlink()


def render(theme,brand,domain,site_dir,config_path):
    if theme not in THEMES:raise ValueError('UNKNOWN_API_SITE_THEME')
    if not isinstance(brand,str) or not brand.strip() or len(brand)>160:raise ValueError('PUBLIC_SITE_NAME_REQUIRED')
    if not re.fullmatch(r'(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?',domain):raise ValueError('PUBLIC_SITE_DOMAIN_REQUIRED')
    topic=THEMES[theme];site_dir=Path(site_dir);config_path=Path(config_path)
    if not site_dir.is_absolute() or site_dir.is_symlink():raise ValueError('ABSOLUTE_SITE_DIRECTORY_REQUIRED')
    if config_path.is_symlink():raise ValueError('API_SITE_CONFIG_SYMLINK_REFUSED')
    config=None
    if config_path.exists():
        config=json.loads(config_path.read_text(encoding='utf-8'))
        if not isinstance(config,dict):raise ValueError('API_SITE_CONFIG_OBJECT_REQUIRED')
        if 'web_identity' in config and not isinstance(config['web_identity'],dict):
            raise ValueError('API_SITE_CONFIG_WEB_IDENTITY_OBJECT_REQUIRED')
    for folder in (site_dir,site_dir/'assets',site_dir/'assets/img'):
        if folder.is_symlink():raise ValueError('API_SITE_SYMLINK_DIRECTORY_REFUSED')
        folder.mkdir(parents=True,exist_ok=True)
        folder.chmod(0o755)
    figure=f'<figure class="figure"><img src="assets/img/hero.svg" width="860" height="500" alt="{esc(topic["title"])}: illustrative object manifest"><figcaption><code>{esc(topic["object"])}</code> · Example model</figcaption></figure>'
    legend='<div class="legend">'+''.join(f'<span>{esc(label)}</span>' for label in topic['labels'])+'</div>'
    intro=f'<section class="hero"><span class="eyebrow">{esc(topic["title"])} / Documentation preview</span><h1>{esc(topic["heading"]).replace(chr(10),"<br>")}</h1><p class="lead">{esc(topic["summary"])}</p><div class="hero-links"><a href="services.html#example">Read the reference →</a><a href="about.html#model">Explore the model</a></div></section>'
    overview=intro+f'<section class="manifest-layout" aria-label="Illustrative API model"><div>{figure}{legend}</div><div>{code_panel(topic)}<p class="note">{esc(NOTE)}</p></div></section><section class="section"><div class="section-heading"><h2>What the model describes</h2><p>Names and relationships you can recognise in the examples.</p></div>{concepts(topic)}</section><section class="section"><div class="section-heading"><h2>Ways to use this model</h2></div>{uses(topic)}</section>'
    about=f'<section class="hero"><span class="eyebrow">Concepts / {esc(topic["title"])}</span><h1>The object comes first.</h1><p class="lead">{esc(topic["summary"])}</p></section><article class="article" id="model"><h2>Objects and relationships</h2>{concepts(topic)}<img src="assets/img/detail.svg" width="860" height="500" alt="Illustrative relationships in the {esc(topic["title"])} model"><p>Each identifier in this guide is an example. Use the manifest to connect a source object with its parts, versions or related files.</p><a href="services.html#example">Continue to the example reference →</a></article>'
    reference=f'<section class="hero"><span class="eyebrow">Reference / illustrative API</span><h1>{esc(topic["title"])}</h1><p class="lead">Read a request and its response together.</p></section><article class="article"><p class="endpoint"><strong>{esc(topic["method"])}</strong><code>{esc(topic["endpoint"])}</code></p><p>{esc(NOTE)} This page does not send requests.</p>{code_panel(topic)}<h2>Understand the fields</h2>{concepts(topic)}</article>'
    examples=f'<section class="hero"><span class="eyebrow">Examples / {esc(topic["title"])}</span><h1>Start with a concrete case.</h1><p class="lead">Use these scenarios to read the object model in context.</p></section><article class="article">{uses(topic)}<h2>An example to inspect</h2>{code_panel(topic)}<p>{esc(NOTE)} Follow the fields back to the source object to understand their relationships.</p><a href="about.html#model">Review the object model →</a></article>'
    bodies=dict(zip([x[0] for x in PAGES],(overview,about,reference,examples)))
    files={filename:page(topic,brand,domain,filename,title,bodies[filename]) for filename,title in PAGES}
    files.update({'assets/style.css':CSS,'assets/site.js':JS,'assets/img/hero.svg':illustration(topic),'assets/img/detail.svg':illustration(topic,detail=True),
        'favicon.svg':'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect x="2" y="2" width="28" height="28" rx="6" fill="#15766F"/><path d="M9 10h14v4H9zm0 8h14v4H9z" fill="white"/></svg>',
        'robots.txt':f'User-agent: *\nAllow: /\nSitemap: https://{domain}/sitemap.xml\n',
        'sitemap.xml':'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'+''.join(f'<url><loc>https://{esc(domain)}/{name}</loc></url>' for name,_ in PAGES)+'</urlset>'})
    for name,value in files.items():_atomic(site_dir/name,value.encode('utf-8'))
    if config is not None:
        config.setdefault('web_identity',{}).update(company_name=brand,theme=theme,site_path=str(site_dir),pages=[x[0] for x in PAGES],marker=brand,image_source='local-svg')
        mode=stat.S_IMODE(config_path.stat().st_mode)
        _atomic(config_path,(json.dumps(config,ensure_ascii=False,indent=2)+'\n').encode('utf-8'),mode)
    return dict(theme=theme,pages=[x[0] for x in PAGES],files=len(files),image_source='local-svg')


if __name__=='__main__':
    print(json.dumps(render(os.environ['SITE_THEME'],os.environ['WEB_IDENTITY_NAME'],os.environ['DOMAIN'],
        os.environ['WM_SITE_DIR'],os.environ['WM_CONFIG_JSON'])))

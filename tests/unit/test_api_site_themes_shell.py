"""Required Linux shell entrypoint checks; unavailable Bash is a failure, never a skip."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
s=importlib.util.spec_from_file_location('api_site_portable_contract',Path(__file__).with_name('test_api_site_themes.py'))
contract=importlib.util.module_from_spec(s);s.loader.exec_module(contract)

class ShellEntry(unittest.TestCase):
    """Use actual CLI collection/render/validator; no installer or root operation."""
    @classmethod
    def setUpClass(cls):
        cls.bash=shutil.which('bash')
        if os.name=='nt':
            git=Path(shutil.which('git')).resolve()
            candidates=[git.parent.parent/'bin/bash.exe',Path('C:/Program Files/Git/bin/bash.exe')]
            cls.bash=next((str(p) for p in candidates if p.is_file()),cls.bash)
        if not cls.bash:raise RuntimeError('BASH_REQUIRED_FOR_ENTRYPOINT_REGRESSION')

    def test_all_api_flags_pass_real_input_validation_without_requesting_photo_credentials(self):
        common=(contract.ROOT/'scripts/00_common.sh').as_posix()
        script='set -eu\nsource "$WM_TEST_COMMON"\nwm_parse_args --domain docs.example.test --email docs@example.test --node-id docs-example --role standalone --site-theme "$WM_TEST_THEME"\nread(){ echo UNEXPECTED_INTERACTIVE_READ >&2; return 97; }\nwm_collect_inputs\nprintf "%s" "$SITE_THEME"\n'
        for theme in contract.m.THEMES:
            with self.subTest(theme=theme):
                env=dict(os.environ,WM_TEST_COMMON=common,DOMAIN='docs.example.test',EMAIL='docs@example.test',
                    WEB_IDENTITY_NAME='Object Harbor',SITE_THEME=theme,WM_TEST_THEME=theme,PEXELS_API_KEY='')
                done=subprocess.run([self.bash,'--noprofile','--norc','-c',script],env=env,capture_output=True,timeout=15)
                self.assertEqual(done.returncode,0,done.stderr.decode(errors='replace'));self.assertEqual(done.stdout.decode().strip(),theme)

    def test_actual_generation_function_and_required_asset_validator(self):
        with tempfile.TemporaryDirectory(dir=contract.TMP) as name:
            folder=Path(name);config=folder/'config.json';config.write_text('{}',encoding='utf-8')
            env=dict(os.environ,WM_TEST_SCRIPT=(contract.ROOT/'scripts/04_web_identity.sh').as_posix(),
                DOMAIN='docs.example.test',WEB_IDENTITY_NAME='Object Harbor',SITE_THEME='cloud-storage-api',
                WM_SITE_DIR=str(folder/'site'),WM_CONFIG_JSON=str(config),WM_TEST_PYTHON=__import__('sys').executable)
            script='set -eu\nwm_info(){ :; }; wm_success(){ :; }; wm_fail(){ echo "$*" >&2; exit 99; }\npython3(){ "$WM_TEST_PYTHON" -I -B "$@"; }\nsource "$WM_TEST_SCRIPT"\nwm_generate_web_identity\n'
            done=subprocess.run([self.bash,'--noprofile','--norc','-c',script],env=env,capture_output=True,timeout=30)
            self.assertEqual(done.returncode,0,done.stderr.decode(errors='replace'))
            self.assertEqual(json.loads(config.read_bytes())['web_identity']['theme'],'cloud-storage-api')

    def test_existing_generation_entrypoint_refuses_bad_state_without_changing_site(self):
        with tempfile.TemporaryDirectory(dir=contract.TMP) as name:
            folder=Path(name);config=folder/'config.json';site=folder/'site'
            original={'node':{'retained':'synthetic-node-state'},'web_identity':{}}
            config.write_text(json.dumps(original),encoding='utf-8')
            contract.m.render('cloud-storage-api','Object Harbor','docs.example.test',site,config)
            (site/'owner-note.txt').write_text('keep',encoding='utf-8')
            before={str(path.relative_to(site)):path.read_bytes() for path in site.rglob('*') if path.is_file()}
            env=dict(os.environ,WM_TEST_SCRIPT=(contract.ROOT/'scripts/04_web_identity.sh').as_posix(),
                DOMAIN='docs.example.test',WEB_IDENTITY_NAME='Object Harbor',SITE_THEME='digital-assets-api',PEXELS_API_KEY='',
                WM_SITE_DIR=str(site),WM_CONFIG_JSON=str(config),WM_TEST_PYTHON=__import__('sys').executable)
            script='set -eu\nwm_info(){ :; }; wm_success(){ :; }; wm_fail(){ exit 99; }\ncurl(){ return 98; }; wget(){ return 98; }\npython3(){ "$WM_TEST_PYTHON" -I -B "$@"; }\nsource "$WM_TEST_SCRIPT"\nwm_generate_web_identity\n'
            for payload in (b'null',b'{"web_identity": []}'):
                with self.subTest(payloadKind=payload[:20]):
                    config.write_bytes(payload)
                    done=subprocess.run([self.bash,'--noprofile','--norc','-c',script],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
                    self.assertNotEqual(done.returncode,0)
                    self.assertEqual(config.read_bytes(),payload)
                    after={str(path.relative_to(site)):path.read_bytes() for path in site.rglob('*') if path.is_file()}
                    self.assertEqual(after,before)


if __name__=='__main__':unittest.main(verbosity=2)

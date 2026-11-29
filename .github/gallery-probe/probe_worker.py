"""Run only sealed synthetic gallery diagnostics on one native Cocoa host."""
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import zipfile

import probe_protocol as p

REPOSITORY='kanarskianton1/SortAI-Photo-Releases'
BRANCH='build-check/macos-arm64-3932-gallery-probe1'
SECRET='SORTAI_GALLERY_PROBE_3932_1'
RESULT='gallery-diagnostic.enc'
MAX_RESULT=2*1024**2


def context():
    p.require(sys.platform=='darwin' and platform.machine()=='arm64' and platform.mac_ver()[0].startswith('15.'))
    p.require(os.environ.get('GITHUB_REPOSITORY')==REPOSITORY
              and os.environ.get('GITHUB_REF')=='refs/heads/'+BRANCH
              and os.environ.get('GITHUB_EVENT_NAME')=='push')
    run,attempt,commit=(os.environ.get(key,'') for key in ('GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT','GITHUB_SHA'))
    p.require(p.matches(run,r'[1-9][0-9]{0,19}') and attempt=='1' and p.matches(commit,r'[a-f0-9]{40}'))
    temp=Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    p.require(temp.is_dir())
    return temp,int(run),commit


def extract_job(bundle,scratch):
    limits={'source.zip':8*1024**2,'job.json':16384,'gallery_probe_tests.py':128*1024}
    with zipfile.ZipFile(bundle) as archive:
        entries=archive.infolist()
        p.require(len(entries)==len(limits) and {entry.filename for entry in entries}==set(limits))
        for entry in entries:
            p.require(0<entry.file_size<=limits[entry.filename])
            p.extract_member(archive,entry,scratch/entry.filename)
    job=p.parse_object((scratch/'job.json').read_bytes(),
        {'schema','purpose','source_commit','source_zip_sha256','runner_sha256','requirements_sha256','test_ids'})
    p.require(job['schema']==1 and job['purpose']=='synthetic-gallery-cocoa-probe'
              and p.matches(job['source_commit'],r'[a-f0-9]{40}')
              and all(p.matches(job[key],r'[a-f0-9]{64}') for key in
                      ('source_zip_sha256','runner_sha256','requirements_sha256')))
    ids=job['test_ids']
    p.require(isinstance(ids,list) and len(ids)>=8 and len(ids)<=32 and len(ids)==len(set(ids))
              and all(p.matches(value,r'test_gallery_interactivity[.]GalleryInteractivityTests[.]test_[A-Za-z0-9_]+') for value in ids))
    p.require(p.file_digest(scratch/'source.zip')==job['source_zip_sha256']
              and p.file_digest(scratch/'gallery_probe_tests.py')==job['runner_sha256'])
    return job


def private_run(arguments,cwd,environment,log,timeout):
    with log.open('ab') as output:
        result=subprocess.run(arguments,cwd=cwd,env=environment,stdin=subprocess.DEVNULL,
            stdout=output,stderr=subprocess.STDOUT,timeout=timeout)
    return result.returncode


def run(temp,run_id,workflow_commit):
    secret=os.environ.pop(SECRET,'');token=os.environ.pop('GH_TOKEN','')
    p.require(0<len(token)<=4096)
    work=temp/f'sortai-gallery-probe-{run_id}-1';work.mkdir(mode=0o700)
    report=dict(schema=1,purpose='synthetic-gallery-cocoa-probe',ok=False,run_id=run_id,
        run_attempt=1,workflow_commit=workflow_commit,platform='macos-arm64',host=platform.mac_ver()[0],
        model_assets_used=False,inference_executed=False,packaging_executed=False,release_validation=False)
    started=time.monotonic();exit_code=1;phase='receive'
    with TemporaryDirectory(prefix='private-gallery-',dir=work) as name:
        scratch=Path(name);log=scratch/'private.log';log.write_bytes(b'')
        try:
            encrypted=scratch/'input.enc';bundle=scratch/'input.zip'
            key=p.receive(secret,encrypted,token);del secret;del token
            phase='authenticate';p.decrypt(encrypted,bundle,key);del key;encrypted.unlink()
            phase='job';job=extract_job(bundle,scratch);bundle.unlink()
            source=scratch/'source';p.extract_source(scratch/'source.zip',source,job['source_commit'])
            source_before={path.relative_to(source).as_posix():p.file_digest(path) for path in source.rglob('*.py')}
            p.require(p.file_digest(source/'requirements-photo.txt')==job['requirements_sha256'])
            requirements=(source/'requirements-photo.txt').read_text(encoding='utf8').splitlines()
            p.require(requirements and all('==' in entry and not entry.startswith(('-', '#')) for entry in requirements)
                      and all('pyinstaller' not in entry.casefold() for entry in requirements))
            report.update(source_commit=job['source_commit'],source_zip_sha256=job['source_zip_sha256'],
                probe_runner_sha256=job['runner_sha256'],requirements_sha256=job['requirements_sha256'],
                input_descriptor=dict(p.INPUTS_VERIFIED['source']),expected_test_ids=job['test_ids'])
            home=scratch/'home';home.mkdir();data=scratch/'data';data.mkdir()
            environment={key:os.environ[key] for key in
                ('PATH','TMPDIR','USER','LOGNAME','LANG','LC_ALL','SSL_CERT_FILE','SSL_CERT_DIR') if key in os.environ}
            environment.update(HOME=str(home),SORT_AI_DATA_DIR=str(data),QT_QPA_PLATFORM='cocoa',
                PYTHONIOENCODING='utf-8',PYTHONDONTWRITEBYTECODE='1',PIP_DISABLE_PIP_VERSION_CHECK='1',
                QTWEBENGINE_CHROMIUM_FLAGS='--disable-background-networking --host-resolver-rules=MAP * ~NOTFOUND --disable-component-update')
            phase='venv'
            p.require(private_run([sys.executable,'-m','venv',str(scratch/'venv')],source,environment,log,60)==0)
            python=scratch/'venv/bin/python';phase='pinned-runtime-dependencies'
            p.require(private_run([str(python),'-m','pip','install','--only-binary=:all:',
                '--disable-pip-version-check','-r','requirements-photo.txt'],source,environment,log,240)==0)
            phase='cocoa-gallery-tests';result=scratch/'result.json'
            code=private_run([str(python),str(scratch/'gallery_probe_tests.py'),'--output',str(result)],
                source,environment,log,150)
            p.require(result.is_file() and not result.is_symlink() and 0<result.stat().st_size<=768*1024)
            value=json.loads(result.read_bytes())
            report['tests']=value
            source_after={path.relative_to(source).as_posix():p.file_digest(path) for path in source.rglob('*.py')}
            report.update(source_tree_before=source_before,source_tree_after=source_after,
                          source_tree_unchanged=source_before==source_after)
            p.require(value.get('schema')==1 and sorted(value.get('test_ids',[]))==sorted(job['test_ids'])
                and value.get('tests_run')==len(job['test_ids']) and value.get('skipped')==0
                and value.get('qpa')=='cocoa' and value.get('pyside6')=='6.8.3'
                and value.get('qt')=='6.8.3'
                and value.get('forbidden_work_attempts')==dict(network=0,inference=0,browser=0,download=0)
                and all(value.get('guards',{}).get(key) is True for key in
                    ('network_blocked','qt_network_blocked','browser_blocked','inference_blocked','downloads_blocked'))
                and value.get('guards',{}).get('qt_webengine_loaded') is False
                and source_before==source_after
                and value.get('source_unchanged') is True
                and value.get('observational_instrumentation_only') is True)
            report['ok']=code==0 and value.get('ok') is True and value.get('failures')==0 and value.get('errors')==0
            exit_code=0 if report['ok'] else 1
        except Exception as error:
            report.update(error_type=type(error).__name__,phase=phase)
        finally:
            report['elapsed_seconds']=round(time.monotonic()-started,3)
            # All private command output stays inside the authenticated envelope.
            with log.open('rb') as stream:
                size=stream.seek(0,os.SEEK_END);stream.seek(max(0,size-192*1024))
                report['private_log_tail']=stream.read(192*1024).decode('utf8',errors='replace')
            plain=scratch/'diagnostic.json'
            raw=(json.dumps(report,sort_keys=True,separators=(',',':'))+'\n').encode()
            p.require(len(raw)<=MAX_RESULT)
            plain.write_bytes(raw);p.seal_diagnostic(plain,work/RESULT)
    print('Sealed synthetic gallery diagnostic prepared.',flush=True)
    return exit_code


def upload(temp,run_id,workflow_commit):
    p.require(bool(os.environ.get('GH_TOKEN')) and SECRET not in os.environ)
    work=temp/f'sortai-gallery-probe-{run_id}-1';path=work/RESULT
    p.require(path.is_file() and not path.is_symlink() and 60<path.stat().st_size<=MAX_RESULT+60)
    tag=f'gallery-probe-diagnostic-{run_id}-attempt-1'
    log=work/'upload.log'
    with log.open('xb') as output:
        subprocess.run(['gh','release','create',tag,str(path),'--repo',REPOSITORY,'--draft','--prerelease',
            '--target',workflow_commit,'--title',f'Sealed gallery diagnostic {run_id}',
            '--notes','Synthetic gallery diagnostic only; no application release.'],
            stdin=subprocess.DEVNULL,stdout=output,stderr=subprocess.STDOUT,timeout=120,check=True,
            env={**os.environ,'GH_PROMPT_DISABLED':'1'})
    print('Sealed gallery diagnostic uploaded to an unpublished draft.',flush=True)


if __name__=='__main__':
    try:
        current=context()
        p.require(len(sys.argv)==2 and sys.argv[1] in ('run','upload'))
        if sys.argv[1]=='run':raise SystemExit(run(*current))
        upload(*current)
    except Exception:
        print('::error::Gallery probe validation failed. Private output was withheld.',file=sys.stderr)
        raise SystemExit(1) from None

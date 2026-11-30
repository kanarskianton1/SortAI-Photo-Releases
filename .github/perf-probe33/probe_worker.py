"""Replay the exact native pre-test context; retain only a sealed phase diagnostic."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import zipfile

import probe_protocol as p

REPOSITORY='kanarskianton1/SortAI-Photo-Releases'
BRANCH='build-check/macos-arm64-3933-perf-probe1'
NATIVE_SECRET='SORTAI_NATIVE_COMPAT_3933_RETRY2'
OVERLAY_SECRET='SORTAI_PERF_OVERLAY_3933_1'
PURPOSE='native-context-640d-phase-probe33'
RESULT='perf-diagnostic.enc'
MAX_RESULT=2*1024**2
HERE=Path(__file__).resolve().parent


def context():
    p.require(sys.platform=='darwin' and platform.machine()=='arm64' and platform.mac_ver()[0].startswith('15.'))
    p.require(os.environ.get('GITHUB_REPOSITORY')==REPOSITORY
        and os.environ.get('GITHUB_REF')=='refs/heads/'+BRANCH and os.environ.get('GITHUB_EVENT_NAME')=='push')
    run,attempt,commit=(os.environ.get(key,'') for key in ('GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT','GITHUB_SHA'))
    p.require(p.matches(run,r'[1-9][0-9]{0,19}') and attempt=='1' and p.matches(commit,r'[a-f0-9]{40}'))
    temp=Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    p.require(temp.is_dir())
    return temp,int(run),commit


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf8')


def digest_value(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def extract_overlay(bundle,hook):
    p.require(bundle.stat().st_size<=p.MAX_OVERLAY)
    hook.mkdir(mode=0o700)
    limits={'perf_probe_tests.py':192*1024,'sitecustomize.py':32*1024,
            'perf-spec.json':192*1024,'overlay-job.json':8192}
    with zipfile.ZipFile(bundle) as archive:
        entries=archive.infolist()
        p.require(len(entries)==4 and {entry.filename for entry in entries}==set(limits)
            and sum(entry.file_size for entry in entries)<=p.MAX_OVERLAY)
        for entry in entries:
            p.require(0<entry.file_size<=limits[entry.filename])
            p.extract_member(archive,entry,hook/entry.filename)
    job=p.parse_object((hook/'overlay-job.json').read_bytes(),
        {'schema','purpose','source_commit','native_input_sha256','files'})
    p.require(type(job['schema']) is int and job['schema']==1 and job['purpose']==PURPOSE and job['source_commit']==p.SOURCE
        and job['native_input_sha256']==p.NATIVE_INPUT_SHA
        and isinstance(job['files'],dict) and set(job['files'])==set(limits)-{'overlay-job.json'})
    for name,record in job['files'].items():
        p.require(isinstance(record,dict) and set(record)=={'size','sha256'}
            and type(record['size']) is int and record['size']==(hook/name).stat().st_size
            and record['sha256']==p.file_digest(hook/name))
    spec=json.loads((hook/'perf-spec.json').read_bytes(),object_pairs_hook=p.unique_object)
    p.require(spec.get('source_commit')==p.SOURCE and type(spec.get('schema')) is int and spec.get('schema')==1
        and spec.get('native_modules')==p.NATIVE_MODULES and spec.get('expected_skips')==0
        and isinstance(spec.get('all_test_ids'),list) and isinstance(spec.get('test_ids'),list)
        and bool(spec['test_ids']) and spec['test_ids']==spec['all_test_ids'][:len(spec['test_ids'])]
        and spec.get('target_test_id')==spec['test_ids'][-1])
    return job,spec


def source_manifest(archive,spec):
    expected=spec.get('source_python_hashes')
    p.require(isinstance(expected,dict) and len(expected)==280)
    with zipfile.ZipFile(archive) as bundle:
        entries=[entry for entry in bundle.infolist() if not entry.is_dir() and entry.filename.endswith('.py')]
        p.require(len(entries)==len(expected) and {entry.filename for entry in entries}==set(expected))
        for entry in entries:
            p.require(p.matches(expected[entry.filename],r'[a-f0-9]{64}')
                and hashlib.sha256(bundle.read(entry)).hexdigest()==expected[entry.filename])
    return dict(expected)


def source_fingerprints(source,names):
    # Never walk the native source/.venv-macos tree or retain its dependencies.
    return {name:p.file_digest(source/name) for name in names}


def run_private(arguments,cwd,environment,log,timeout,phases,label):
    started=time.perf_counter()
    with log.open('ab') as output:
        try:
            result=subprocess.run(arguments,cwd=cwd,env=environment,stdin=subprocess.DEVNULL,
                stdout=output,stderr=subprocess.STDOUT,timeout=timeout)
            code=result.returncode
        except subprocess.TimeoutExpired:
            phases.append(dict(phase=label,returncode=None,timed_out=True,
                               seconds=round(time.perf_counter()-started,6),timeout_seconds=timeout))
            raise
    phases.append(dict(phase=label,returncode=code,timed_out=False,
                       seconds=round(time.perf_counter()-started,6),timeout_seconds=timeout))
    return code


def fetch_model():
    # The sole token-bearing child is bounded by its parent's180s timeout.
    p.require(sys.platform=='darwin' and platform.machine()=='arm64'
        and len(sys.argv)==4 and sys.argv[2]=='--output')
    token=os.environ.pop('GH_TOKEN','')
    p.require(0<len(token)<=4096 and NATIVE_SECRET not in os.environ and OVERLAY_SECRET not in os.environ)
    descriptor=p.read_descriptor('models-input.json',kind='models',limit=512*1024**2)
    p.require(descriptor['size']==p.MODEL_SIZE and descriptor['sha256']==p.MODEL_SHA)
    destination=Path(sys.argv[3]).absolute()
    p.require(destination.name=='models.zip' and destination.parent.is_dir()
        and not destination.parent.is_symlink() and not destination.exists())
    p.durable_assets.download(token,descriptor,destination,kind='models',limit=512*1024**2)
    del token
    print('Verified existing native model bundle received.',flush=True)


def model_inventory(source):
    manifest=json.loads((source/'build-models.json').read_bytes())
    names={'face_detection_yunet_2023mar.onnx','glintr100.onnx',
           'face_recognition_sface_2021dec.onnx','arcface_r100.onnx'}
    p.require(manifest.get('schema')==1 and set(manifest.get('files',{}))==names)
    files=manifest['files']
    p.require(sum(record['bytes'] for record in files.values())==436213720)
    for name,record in files.items():
        path=source/'models'/name
        p.require(path.is_file() and not path.is_symlink() and path.stat().st_size==record['bytes']
            and p.matches(record['sha256'],r'[a-f0-9]{64}'))
    # The exact pinned build_models.py verifier already compared ALL real hashes
    # in a separate child. Avoid adding a fourth436MiB read before the tests.
    return dict(files=files,total_bytes=436213720,verified_by_original_child=True,
                additional_full_model_hash_pass=False)


def validate_tests(value,spec,code):
    p.require(value.get('schema')==1 and value.get('source_commit')==p.SOURCE
        and value.get('test_ids')==spec['test_ids'] and value.get('all_test_ids')==spec['all_test_ids']
        and value.get('native_modules')==spec['native_modules'] and value.get('target_test_id')==spec['target_test_id']
        and value.get('tests_run')==len(spec['test_ids']) and value.get('skipped')==0
        and type(value.get('failures')) is int and type(value.get('errors')) is int
        and value.get('qpa')=='cocoa' and value.get('pyside6')=='6.8.3' and value.get('qt')=='6.8.3'
        and value.get('diagnostic_complete') is True and value.get('exact_prefix_executed') is True
        and value.get('target_executed') is True and value.get('source_unchanged') is True
        and value.get('original_guard_seconds')==.1 and value.get('fixture_or_timer_modified') is False
        and value.get('gc_policy_modified') is False and value.get('observational_instrumentation_only') is True)
    p.require((code==0)==bool(value.get('ok')))


def fresh_single_case(python,target,source,environment,scratch,report):
    """One uninstrumented warm-disk reference; never replace the prefix result."""
    fresh_environment={**environment,'QT_QPA_PLATFORM':'cocoa'}
    p.require('PYTHONPATH' not in fresh_environment)
    log=scratch/'fresh-single-case.log';timed_out=False;code=None
    started=time.perf_counter()
    try:
        code=run_private([str(python),'-m','unittest',target],source,fresh_environment,log,120,
                         report['phases'],'fresh-uninstrumented-single-case')
    except subprocess.TimeoutExpired:
        timed_out=True
    except Exception as error:
        report['fresh_single_case']=dict(source_commit=p.SOURCE,test_id=target,
            phase='fresh-uninstrumented-single-case',error_type=type(error).__name__,
            cold_native_proof=False,release_validation=False,affects_prefix_outcome=False)
        return
    size=log.stat().st_size
    with log.open('rb') as stream:
        stream.seek(max(0,size-64*1024));raw=stream.read(64*1024)
    text=raw.decode('utf8',errors='replace').replace('\r\n','\n')
    summaries=re.findall(r'^Ran ([0-9]+) tests? in ([0-9.]+)s$',text,re.MULTILINE)
    summary=summaries[-1] if len(summaries)==1 else None
    skipped=re.search(r'\bskipped=([0-9]+)',text)
    timings=re.findall(r'^distinct640D bytes / Qt maxgap / queued admission seconds\s+([0-9]+)\s+([0-9.eE+-]+)\s+([0-9.eE+-]+)\s*$',text,re.MULTILINE)
    report['fresh_single_case']=dict(source_commit=p.SOURCE,test_id=target,
        phase='fresh-uninstrumented-single-case',returncode=code,timed_out=timed_out,
        timeout_seconds=120,elapsed_seconds=round(time.perf_counter()-started,6),
        unittest_summary_present=summary is not None,tests_run=int(summary[0]) if summary else None,
        skipped=int(skipped.group(1)) if skipped else 0,
        passed=code==0 and summary is not None and int(summary[0])==1 and '\nOK\n' in text,
        pythonpath_present=False,private_hook_enabled=False,qpa='cocoa',
        environment_sha256=digest_value(fresh_environment),
        source_models_and_dependencies_reused=True,original_fixture_and_timer_preserved=True,
        original_guard_seconds=.1,reference='One fresh process after the actual native prefix; disk already warm',
        cold_native_proof=False,release_validation=False,affects_prefix_outcome=False,
        original_timing_stdout=[dict(database_bytes=int(a),qt_maxgap_seconds=float(b),
                                    queued_admission_seconds=float(c)) for a,b,c in timings[-1:]],
        stdout_evidence=dict(size=size,sha256=p.file_digest(log),retained_tail_bytes=len(raw),tail=text))


def run(temp,run_id,workflow_commit):
    native_secret=os.environ.pop(NATIVE_SECRET,'');overlay_secret=os.environ.pop(OVERLAY_SECRET,'')
    token=os.environ.pop('GH_TOKEN','')
    p.require(0<len(token)<=4096)
    work=temp/f'sortai-relay-{run_id}-1';work.mkdir(mode=0o700)
    report=dict(schema=1,purpose=PURPOSE,ok=False,diagnostic_complete=False,run_id=run_id,
        run_attempt=1,workflow_commit=workflow_commit,source_commit=p.SOURCE,
        platform='macos-arm64',host=platform.mac_ver()[0],packaging_executed=False,
        release_validation=False,artifact_installation_or_publication=False,phases=[])
    started=time.perf_counter();exit_code=1;phase='receive'
    with TemporaryDirectory(prefix='private-native-build-',dir=work) as name:
        scratch=Path(name);source=scratch/'source';hook=scratch/'private-hook'
        log=scratch/'private.log';log.write_bytes(b'')
        try:
            native_encrypted=scratch/'native.enc';native_bundle=scratch/'native.zip'
            key=p.receive_bound(native_secret,native_encrypted,token,'native-input.json',limit=16*1024**2)
            del native_secret
            phase='authenticate-native';p.decrypt(native_encrypted,native_bundle,key);del key;native_encrypted.unlink()
            phase='native-job';job=p.extract_job(native_bundle,scratch);native_bundle.unlink()
            p.require(job['source_commit']==p.SOURCE)
            overlay_encrypted=scratch/'overlay.enc';overlay_bundle=scratch/'overlay.zip'
            phase='receive-overlay'
            key=p.receive_bound(overlay_secret,overlay_encrypted,token,'overlay-input.json',limit=p.MAX_OVERLAY_ENCRYPTED)
            del overlay_secret
            phase='authenticate-overlay';p.decrypt_overlay(overlay_encrypted,overlay_bundle,key);del key;overlay_encrypted.unlink()
            overlay_job,spec=extract_overlay(overlay_bundle,hook);overlay_bundle.unlink()
            names=source_manifest(scratch/'source.zip',spec)
            report.update(native_input_descriptor=p.INPUTS_VERIFIED['native-input.json'],
                overlay_input_descriptor=p.INPUTS_VERIFIED['overlay-input.json'],overlay_job=overlay_job)
            phase='extract-native-source';p.extract_source(scratch/'source.zip',source,p.SOURCE)
            (scratch/'source.zip').unlink()
            before=source_fingerprints(source,names);p.require(before==names)
            environment=p.build_environment(job)
            p.require('SORT_AI_DATA_DIR' not in environment and 'PYTHONPATH' not in environment
                and 'QTWEBENGINE_CHROMIUM_FLAGS' not in environment and 'PIP_DISABLE_PIP_VERSION_CHECK' not in environment)
            models=p.read_descriptor('models-input.json',kind='models',limit=512*1024**2)
            p.require(job.pop('models')==models and models['sha256']==p.MODEL_SHA and models['size']==p.MODEL_SIZE)
            report['models_descriptor']=models
            report['environment']=dict(base_keys=sorted(environment),base_sha256=digest_value(environment),
                data_override_present=False,home_inherited_from_ephemeral_runner=True,
                base_qpa=environment['QT_QPA_PLATFORM'],private_process_secrets_present=False)
            phase='fetch-existing-native-models'
            fetch_environment={key:value for key,value in environment.items() if key in
                ('PATH','HOME','TMPDIR','USER','LOGNAME','LANG','LC_ALL','DEVELOPER_DIR','SSL_CERT_FILE','SSL_CERT_DIR')}
            fetch_environment['GH_TOKEN']=token
            p.require(run_private([sys.executable,str(Path(__file__).resolve()),'fetch-model','--output',str(scratch/'models.zip')],
                source,fetch_environment,log,180,report['phases'],phase)==0)
            del fetch_environment;del token
            phase='verify-native-models'
            p.require(run_private([sys.executable,'build_models.py','verify','--archive',str(scratch/'models.zip'),
                '--destination','models'],source,environment,log,120,report['phases'],phase)==0)
            (scratch/'models.zip').unlink()
            report['model_verification']=model_inventory(source)
            python=source/'.venv-macos/bin/python'
            if not python.is_file():
                phase='native-venv'
                p.require(run_private([sys.executable,'-m','venv','.venv-macos'],source,environment,log,60,report['phases'],phase)==0)
            phase='native-build-dependencies'
            p.require(run_private([str(python),'-m','pip','install','--disable-pip-version-check','-r','requirements-build.txt'],
                source,environment,log,240,report['phases'],phase)==0)
            test_environment={**environment,'QT_QPA_PLATFORM':'cocoa','PYTHONPATH':str(hook)}
            report['environment'].update(test_keys=sorted(test_environment),test_sha256=digest_value(test_environment),
                only_final_addition='PYTHONPATH=private-hook',only_final_override='QT_QPA_PLATFORM=cocoa')
            phase='actual-native-unittest-prefix'
            code=run_private([str(python),'-m','unittest',*spec['native_modules']],source,test_environment,
                log,420,report['phases'],phase)
            result=scratch/'perf-result.json'
            p.require(result.is_file() and not result.is_symlink() and 0<result.stat().st_size<=1024**2)
            value=json.loads(result.read_bytes());report['tests']=value;report['original_unittest_returncode']=code
            validate_tests(value,spec,code)
            phase='fresh-uninstrumented-single-case'
            fresh_single_case(python,spec['target_test_id'],source,environment,scratch,report)
            # Do not add dependency metadata imports/IO before the measured
            # native process. This separate audit child runs only afterwards.
            phase='dependency-metadata';versions=scratch/'dependency-versions.json'
            version_code="import importlib.metadata as m,json,pathlib,sys; pathlib.Path(sys.argv[1]).write_text(json.dumps({d.metadata['Name']:d.version for d in m.distributions()},sort_keys=True),encoding='utf8')"
            p.require(run_private([str(python),'-c',version_code,str(versions)],source,environment,log,30,report['phases'],phase)==0)
            p.require(versions.is_file() and versions.stat().st_size<=64*1024)
            report['dependency_versions']=json.loads(versions.read_bytes())
            after=source_fingerprints(source,names)
            report.update(source_tree_before=before,source_tree_after=after,source_tree_unchanged=before==after)
            p.require(before==after)
            report['diagnostic_complete']=True
            report['ok']=code==0 and value.get('ok') is True and value['failures']==value['errors']==0
            exit_code=0 if report['ok'] else 1
        except Exception as error:
            report.update(error_type=type(error).__name__,phase=phase)
        finally:
            report['elapsed_seconds']=round(time.perf_counter()-started,3)
            with log.open('rb') as stream:
                size=stream.seek(0,os.SEEK_END);stream.seek(max(0,size-192*1024))
                report['private_log_tail']=stream.read(192*1024).decode('utf8',errors='replace')
            plain=scratch/'diagnostic.json';raw=canonical(report)+b'\n';p.require(len(raw)<=MAX_RESULT)
            plain.write_bytes(raw);p.seal_diagnostic(plain,work/RESULT)
    print('Sealed exact-native-context phase diagnostic prepared.',flush=True)
    return exit_code


def upload(temp,run_id,workflow_commit):
    p.require(bool(os.environ.get('GH_TOKEN')) and NATIVE_SECRET not in os.environ and OVERLAY_SECRET not in os.environ)
    work=temp/f'sortai-relay-{run_id}-1';path=work/RESULT
    p.require(path.is_file() and not path.is_symlink() and 60<path.stat().st_size<=MAX_RESULT+60)
    tag=f'perf-probe33-diagnostic-{run_id}-attempt-1'
    with (work/'upload.log').open('xb') as output:
        subprocess.run(['gh','release','create',tag,str(path),'--repo',REPOSITORY,'--draft','--prerelease',
            '--target',workflow_commit,'--title',f'Sealed exact-native-context phase diagnostic {run_id}',
            '--notes','Synthetic performance diagnostic only; no application release.'],
            stdin=subprocess.DEVNULL,stdout=output,stderr=subprocess.STDOUT,timeout=120,check=True,
            env={**os.environ,'GH_PROMPT_DISABLED':'1'})
    print('Sealed exact-native-context diagnostic retained in an unpublished draft.',flush=True)


if __name__=='__main__':
    try:
        if len(sys.argv)>1 and sys.argv[1]=='fetch-model':
            fetch_model();raise SystemExit(0)
        current=context();p.require(len(sys.argv)==2 and sys.argv[1] in ('run','upload'))
        if sys.argv[1]=='run':raise SystemExit(run(*current))
        upload(*current)
    except Exception:
        print('::error::Exact-native-context probe failed; private details were withheld.',file=sys.stderr)
        raise SystemExit(1) from None

"""Exact reviewed native extraction/environment helpers plus bounded probe transport."""
INPUTS_VERIFIED = {}
VERSION = '3.9.32'
import durable_assets
from contextlib import contextmanager
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unicodedata
import urllib.parse
import urllib.request
import zipfile
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
MAX_ENCRYPTED = 1024 ** 3
MAX_SOURCE = 128 * 1024 ** 2
CHUNK = 1024 ** 2
AAD = b'SORTAI_NATIVE_JOB_V1\n'
DIAGNOSTIC_PUBLIC = bytes.fromhex('79f655a57862f75de84220b33aa91e25acebfddca1f7312ac8c47836cbcd9a10')
DIAGNOSTIC_INFO = b'sortai-relay-diagnostic-v1'
DIAGNOSTIC_LIMIT = 2 * 1024 ** 2

def require(condition):
    if not condition:
        raise ValueError('Relay validation failed.')

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result

def parse_object(raw, fields):
    data = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(data, dict) and data.keys() == fields)
    return data

def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None

def decrypt(encrypted, decrypted, key):
    size = encrypted.stat().st_size
    require(28 < size <= MAX_ENCRYPTED)
    with encrypted.open('rb') as source:
        nonce = source.read(12)
        source.seek(-16, os.SEEK_END)
        tag = source.read(16)
        decipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        decipher.authenticate_additional_data(AAD)
        source.seek(12)
        remaining = size - 28
        with decrypted.open('xb') as output:
            while remaining:
                block = source.read(min(remaining, CHUNK))
                require(bool(block))
                remaining -= len(block)
                output.write(decipher.update(block))
            output.write(decipher.finalize())

def member_type(entry):
    return stat.S_IFMT(entry.external_attr >> 16)

def extract_member(archive, entry, destination):
    require(not entry.is_dir() and member_type(entry) in (0, stat.S_IFREG) and (not entry.flag_bits & 1))
    with archive.open(entry) as source, destination.open('xb') as output:
        shutil.copyfileobj(source, output, CHUNK)
    require(destination.stat().st_size == entry.file_size)

def extract_job(bundle, scratch):
    limits = {'source.zip': MAX_SOURCE, 'job.json': 8192}
    with zipfile.ZipFile(bundle) as archive:
        entries = archive.infolist()
        require(len(entries) == len(limits) and {entry.filename for entry in entries} == limits.keys() and (sum((entry.file_size for entry in entries)) <= MAX_ENCRYPTED))
        for entry in entries:
            require(0 < entry.file_size <= limits[entry.filename])
            extract_member(archive, entry, scratch / entry.filename)
    job = parse_object((scratch / 'job.json').read_bytes(), {'source_commit', 'version', 'cloud_url', 'cloud_server_id', 'models'})
    require(job['version'] == VERSION and matches(job['source_commit'], '[a-f0-9]{40}') and matches(job['cloud_server_id'], '[A-Za-z0-9][A-Za-z0-9._:-]{0,199}') and isinstance(job['cloud_url'], str) and (0 < len(job['cloud_url']) <= 2048) and (not any((ord(char) < 33 for char in job['cloud_url']))))
    url = urllib.parse.urlsplit(job['cloud_url'])
    require(url.scheme == 'https' and bool(url.hostname) and (url.username is None) and (url.password is None) and (not url.query) and (not url.fragment) and (url.path in ('', '/')))
    durable_assets.validate_descriptor(job['models'], kind='models', limit=512 * 1024 ** 2)
    return job

def extract_source(archive_path, destination, commit):
    destination.mkdir(mode=448)
    with zipfile.ZipFile(archive_path) as archive:
        entries = archive.infolist()
        require(0 < len(entries) <= 5000 and archive.comment == commit.encode('ascii') and (sum((entry.file_size for entry in entries)) <= MAX_SOURCE))
        seen = set()
        for entry in entries:
            name = entry.filename[:-1] if entry.is_dir() else entry.filename
            parts = name.split('/')
            require(all((part not in ('', '.', '..') and (not any((char in part for char in '\\:\x00'))) for part in parts)) and parts[0].casefold() not in ('.git', '.local-server', '.release-private', 'data', 'models'))
            identity = unicodedata.normalize('NFC', name).casefold()
            require(identity not in seen)
            seen.add(identity)
            target = destination.joinpath(*parts)
            if entry.is_dir():
                require(member_type(entry) in (0, stat.S_IFDIR) and entry.file_size == 0)
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                extract_member(archive, entry, target)
                if entry.external_attr >> 16 & 73:
                    target.chmod(448)
    require(all(((destination / name).is_file() for name in ('main.py', 'build_models.py', 'build_macos.py'))))

def build_environment(job):
    names = ('PATH', 'HOME', 'TMPDIR', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'DEVELOPER_DIR', 'SSL_CERT_FILE', 'SSL_CERT_DIR')
    environment = {name: os.environ[name] for name in names if name in os.environ}
    environment.update(QT_QPA_PLATFORM='offscreen', PYTHONIOENCODING='utf-8', PYTHONDONTWRITEBYTECODE='1', SORTAI_CLOUD_URL=job['cloud_url'], SORTAI_CLOUD_SERVER_ID=job['cloud_server_id'])
    return environment

def seal_diagnostic(log, destination):
    require(log.is_file() and (not log.is_symlink()))
    with log.open('rb') as source:
        size = source.seek(0, os.SEEK_END)
        source.seek(max(0, size - DIAGNOSTIC_LIMIT))
        tail = source.read(DIAGNOSTIC_LIMIT)
    require(bool(tail))
    ephemeral = X25519PrivateKey.generate()
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(DIAGNOSTIC_PUBLIC))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=DIAGNOSTIC_INFO).derive(shared)
    nonce = os.urandom(12)
    data = ephemeral.public_key().public_bytes_raw() + nonce + AESGCM(key).encrypt(nonce, tail, None)
    with destination.open('xb') as output:
        output.write(data)

SOURCE = '75f407e94ebdb3db276efac7336a6afc778b6ee9'
NATIVE_INPUT_SHA = '87a1fa2f0e57c16e4a059cffb06741118c524eb25f3b238e4eb61491daf93ba2'
NATIVE_INPUT_SIZE = 2405692
MODEL_SHA = 'c5122ff22f006f6aa19f1afe7cbc1a115ea13c05eb858705e6c582acddbe837e'
MODEL_SIZE = 395804317
OVERLAY_AAD = b'SORTAI_PERF_OVERLAY_V1\n'
MAX_OVERLAY = 256 * 1024
MAX_OVERLAY_ENCRYPTED = MAX_OVERLAY + 28


def file_digest(path):
    path=Path(path)
    require(path.is_file() and not path.is_symlink())
    with path.open('rb') as source:
        return hashlib.file_digest(source,'sha256').hexdigest()


def read_descriptor(name, *, kind, limit):
    path=Path(__file__).with_name(name)
    require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=8192)
    value=json.loads(path.read_bytes(),object_pairs_hook=unique_object)
    durable_assets.validate_descriptor(value,kind=kind,limit=limit)
    return value


def receive_bound(secret,destination,token,descriptor_name,*,limit):
    require(isinstance(secret,str) and 0<len(secret)<=16000)
    info=parse_object(secret,{'sha256','key'})
    require(matches(info['key'],r'[a-fA-F0-9]{64}') and matches(info['sha256'],r'[a-f0-9]{64}'))
    descriptor=read_descriptor(descriptor_name,kind='source',limit=limit)
    require(descriptor['sha256']==info['sha256'])
    if descriptor_name=='native-input.json':
        require(descriptor['sha256']==NATIVE_INPUT_SHA and descriptor['size']==NATIVE_INPUT_SIZE)
    else:
        require(descriptor_name=='overlay-input.json' and 28<descriptor['size']<=MAX_OVERLAY_ENCRYPTED)
    durable_assets.download(token,descriptor,destination,kind='source',limit=limit)
    INPUTS_VERIFIED[descriptor_name]=descriptor
    return bytes.fromhex(info['key'])


def decrypt_overlay(encrypted,decrypted,key):
    require(encrypted.is_file() and not encrypted.is_symlink() and 28<encrypted.stat().st_size<=MAX_OVERLAY_ENCRYPTED)
    raw=encrypted.read_bytes()
    plain=AESGCM(key).decrypt(raw[:12],raw[12:],OVERLAY_AAD)
    require(0<len(plain)<=MAX_OVERLAY)
    with decrypted.open('xb') as output:output.write(plain)

NATIVE_MODULES = ['test_archive_scan', 'test_gallery_interactivity', 'test_viewer_images', 'test_download_queue_contention', 'test_face_database_storage', 'test_face_edit_lifecycle', 'test_video_presentation', 'test_video_color', 'test_archive_locations', 'test_archive_locations_integration', 'test_catalog_locations', 'test_cloud_folder_membership', 'test_face_path_relocation', 'test_folder_background_scope', 'test_folder_relocation', 'test_cloud_catalog_projection', 'test_face_job_cooldown', 'test_face_selection_responsiveness', 'test_face_engine_ui', 'test_photo_lightbox', 'test_cloud_albums', 'test_cloud_album_ui', 'test_album_access_feedback', 'test_queued_face_reviews', 'test_face_database_codec', 'test_face_state_copy', 'test_face_ui_snapshot_cooperation', 'test_named_face_corrections', 'test_named_face_ui', 'test_cloud_face_editor']

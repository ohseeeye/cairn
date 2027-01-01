-- Schema version 1. Content lives in blobs/<algorithm>/<encoded digest>.
CREATE TABLE repository (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);
CREATE TABLE blobs (
    digest TEXT PRIMARY KEY,
    size INTEGER NOT NULL CHECK (size >= 0),
    created_at INTEGER NOT NULL
);
CREATE TABLE repository_blob (
    repository_id INTEGER NOT NULL REFERENCES repository(id) ON DELETE CASCADE,
    digest TEXT NOT NULL REFERENCES blobs(digest),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (repository_id, digest)
);
CREATE INDEX repository_blob_digest ON repository_blob(digest);
CREATE TABLE manifests (
    repository_id INTEGER NOT NULL,
    digest TEXT NOT NULL,
    media_type TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    subject TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (repository_id, digest),
    FOREIGN KEY (repository_id, digest) REFERENCES repository_blob(repository_id, digest)
);
-- Subjects may be dangling, as required by the distribution specification.
CREATE INDEX manifests_subject ON manifests(repository_id, subject, digest);
CREATE INDEX manifests_artifact_type ON manifests(artifact_type, repository_id);
CREATE INDEX manifests_repo_created ON manifests(repository_id, created_at DESC, digest ASC);
CREATE TABLE manifest_blob (
    repository_id INTEGER NOT NULL,
    manifest TEXT NOT NULL,
    blob_digest TEXT NOT NULL,
    PRIMARY KEY (repository_id, manifest, blob_digest),
    FOREIGN KEY (repository_id, manifest) REFERENCES manifests(repository_id, digest) ON DELETE CASCADE
);
CREATE INDEX manifest_blob_digest ON manifest_blob(repository_id, blob_digest);
CREATE TABLE manifest_manifest (
    repository_id INTEGER NOT NULL,
    manifest TEXT NOT NULL,
    child_digest TEXT NOT NULL,
    PRIMARY KEY (repository_id, manifest, child_digest),
    FOREIGN KEY (repository_id, manifest) REFERENCES manifests(repository_id, digest) ON DELETE CASCADE
);
CREATE INDEX manifest_manifest_child ON manifest_manifest(repository_id, child_digest);
CREATE TABLE manifest_annotations (
    repository_id INTEGER NOT NULL,
    manifest TEXT NOT NULL,
    annotation_key TEXT NOT NULL,
    annotation_value TEXT NOT NULL,
    PRIMARY KEY (repository_id, manifest, annotation_key),
    FOREIGN KEY (repository_id, manifest) REFERENCES manifests(repository_id, digest) ON DELETE CASCADE
);
CREATE INDEX manifest_annotations_kv ON manifest_annotations(annotation_key, annotation_value, repository_id);
CREATE TABLE tag (
    repository_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    digest TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (repository_id, name),
    FOREIGN KEY (repository_id, digest) REFERENCES manifests(repository_id, digest) ON DELETE CASCADE
);
CREATE INDEX tag_digest ON tag(repository_id, digest);
CREATE INDEX tag_repo_created ON tag(repository_id, created_at DESC);
CREATE TABLE tag_history (
    id INTEGER PRIMARY KEY,
    repository_id INTEGER NOT NULL REFERENCES repository(id) ON DELETE CASCADE,
    tag TEXT NOT NULL,
    digest TEXT NOT NULL,
    media_type TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    size INTEGER NOT NULL CHECK (size >= 0),
    event_type TEXT NOT NULL CHECK (event_type IN ('created', 'deleted')),
    created_at INTEGER NOT NULL
);
CREATE INDEX tag_history_time ON tag_history(repository_id, tag, created_at DESC);
CREATE INDEX tag_history_digest ON tag_history(repository_id, tag, digest, created_at DESC);
CREATE TABLE upload (
    session TEXT PRIMARY KEY,
    repository_id INTEGER NOT NULL REFERENCES repository(id) ON DELETE CASCADE,
    size INTEGER NOT NULL DEFAULT 0 CHECK (size >= 0),
    created_at INTEGER NOT NULL,
    last_upload_at INTEGER NOT NULL
);
CREATE INDEX upload_repository ON upload(repository_id);
CREATE TABLE repo_labels (
    repo TEXT NOT NULL,
    label_key TEXT NOT NULL,
    label_value TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (repo, label_key)
);
CREATE INDEX repo_labels_kv ON repo_labels(label_key, label_value, repo);
CREATE TABLE user_keys (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('ssh', 'gpg')),
    name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    public_key TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(namespace, kind, fingerprint)
);
CREATE INDEX user_keys_ns_user ON user_keys(namespace, user_id, created_at DESC);
CREATE INDEX user_keys_username ON user_keys(namespace, username, created_at DESC);
CREATE TABLE pull_requests (
    repo TEXT NOT NULL,
    number INTEGER NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    author TEXT NOT NULL,
    source_branch TEXT NOT NULL,
    target_branch TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('open', 'merged', 'closed')),
    base_sha TEXT NOT NULL,
    head_sha TEXT NOT NULL,
    merge_sha TEXT NOT NULL DEFAULT '',
    merge_method TEXT NOT NULL DEFAULT '',
    merged_by TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    merged_at INTEGER,
    closed_at INTEGER,
    PRIMARY KEY (repo, number)
);
CREATE INDEX pull_requests_repo_state ON pull_requests(repo, state, number DESC);
CREATE TABLE pr_comments (
    id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    pr_number INTEGER NOT NULL,
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    file_path TEXT NOT NULL DEFAULT '',
    line INTEGER NOT NULL DEFAULT 0,
    side TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    FOREIGN KEY (repo, pr_number) REFERENCES pull_requests(repo, number) ON DELETE CASCADE
);
CREATE INDEX pr_comments_pr ON pr_comments(repo, pr_number, created_at ASC);
CREATE TABLE ci_runs (
    id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    number INTEGER NOT NULL,
    event TEXT NOT NULL,
    ref TEXT NOT NULL,
    ref_name TEXT NOT NULL,
    target_branch TEXT NOT NULL DEFAULT '',
    pr_number INTEGER NOT NULL DEFAULT 0,
    commit_sha TEXT NOT NULL,
    trigger_user TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    release_tag TEXT NOT NULL DEFAULT '',
    error_msg TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    started_at INTEGER,
    finished_at INTEGER,
    UNIQUE(repo, number)
);
CREATE INDEX ci_runs_repo_num ON ci_runs(repo, number DESC);
CREATE INDEX ci_runs_commit ON ci_runs(repo, commit_sha, number DESC);
CREATE TABLE ci_jobs (
    run_id TEXT NOT NULL,
    repo TEXT NOT NULL,
    run_number INTEGER NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL,
    exit_code INTEGER NOT NULL DEFAULT 0,
    logs TEXT NOT NULL DEFAULT '',
    artifacts_json TEXT NOT NULL DEFAULT '',
    started_at INTEGER,
    finished_at INTEGER,
    PRIMARY KEY (repo, run_number, name),
    FOREIGN KEY (repo, run_number) REFERENCES ci_runs(repo, number) ON DELETE CASCADE
);
PRAGMA user_version = 2;

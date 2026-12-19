CREATE TABLE cards (
	id text PRIMARY KEY NOT NULL,
	secret text NOT NULL,
	name text DEFAULT '' NOT NULL,
	avatar text,
	created bigint NOT NULL
);

CREATE UNIQUE INDEX cards_secret_unique ON cards (secret);
CREATE TABLE config (
	id bigint PRIMARY KEY NOT NULL,
	data text NOT NULL
);

CREATE TABLE ledger (
	id text PRIMARY KEY NOT NULL,
	card text NOT NULL,
	created bigint NOT NULL,
	status text NOT NULL,
	cents integer NOT NULL,
	rate integer NOT NULL,
	p integer NOT NULL,
	note text NOT NULL,
	digest text,
	ref text,
	file text,
	FOREIGN KEY (card) REFERENCES cards(id) ON UPDATE no action ON DELETE no action
);

CREATE UNIQUE INDEX ledger_digest_unique ON ledger (digest);
CREATE UNIQUE INDEX ledger_ref_unique ON ledger (ref);
CREATE INDEX cardtime ON ledger (card,created);
CREATE INDEX review ON ledger (status,created);
CREATE TABLE quotas (
	id text PRIMARY KEY NOT NULL,
	used integer NOT NULL,
	expiry bigint NOT NULL
);

CREATE INDEX quota_expiry ON quotas (expiry);
CREATE TABLE shop_access (
	id bigint PRIMARY KEY NOT NULL,
	salt text NOT NULL,
	verifier text NOT NULL,
	session text,
	expires bigint NOT NULL
);

CREATE TABLE uploads(name text PRIMARY KEY, body bytea NOT NULL);
CREATE TABLE mf_private(id integer PRIMARY KEY, pepper text NOT NULL);
INSERT INTO mf_private VALUES (1,gen_random_uuid()::text || gen_random_uuid()::text);

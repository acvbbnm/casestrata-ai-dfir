"""Schema migrations of the core, applied by ``casestrata.core.store.migrate``.

One file per schema version, named ``NNNN_<what_it_does>.sql``, numbered without gaps from 0002
(version 1 is the DDL in ``../schema``). The first line names the database it changes::

    -- db: analysis

A migration changes one database. The other databases only have their version raised, so all
three always carry the same number. A file holds plain DDL and DML: no BEGIN, COMMIT, SAVEPOINT,
PRAGMA, ATTACH or VACUUM (the runner owns the transaction and the settings: the loader refuses
these statements, and the connection refuses the ones that would end the transaction, change a
setting or reach another file).

Whenever a file is added here:

    1. apply the same change to ``../schema/<db>.sql`` (a new case is created from there),
    2. raise ``schema.SCHEMA_VERSION`` to the new number,
    3. rerun ``scripts/build_spec_docs.py``.

``baseline/<db>.sql`` is the DDL as it was at version 1, before the first migration. A test
(``tests/test_core_migrate.py``) creates a case from it, applies every file here and compares the
result with a freshly created case, table by table: a ``../schema/<db>.sql`` that was left
unchanged, or changed differently from the migration, fails there. The baseline never changes.
"""

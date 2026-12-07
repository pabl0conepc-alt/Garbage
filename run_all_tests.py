"""Roda a suíte completa do Garbeige (todos os tests/test_*.py).

Usar como: python3 -m run_all_tests
(O -m garante que __main__ tem __file__, que o yara_engine precisa.)
"""
import glob
import sys
import time
import unittest

if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    mods = sorted(glob.glob("tests/test_*.py"))
    print(f"arquivos de teste: {len(mods)}")
    for f in mods:
        mod = f[:-3].replace("/", ".")
        try:
            suite.addTests(loader.loadTestsFromName(mod))
        except Exception as e:  # noqa: BLE001
            print(f"ERRO AO CARREGAR {mod}: {e}")
    t0 = time.time()
    r = unittest.TextTestRunner(verbosity=0).run(suite)
    print(f"TEMPO: {time.time() - t0:.1f}s")
    print(
        f"TESTS_RUN: {r.testsRun} FAILURES: {len(r.failures)} "
        f"ERRORS: {len(r.errors)} SKIPPED: {len(r.skipped)}"
    )
    for t, _tb in r.failures + r.errors:
        print("FALHA/ERRO:", t)
    sys.exit(0 if r.wasSuccessful() else 1)

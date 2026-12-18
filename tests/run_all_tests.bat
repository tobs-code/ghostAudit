@echo off
REM GhostAudit - Test Runner (Windows, pytest-basiert, V9/V10)

echo ?? GhostAudit - Test Suite Execution
echo ======================================

echo.
echo [1/6] Full pytest suite (deterministic, excludes network TSA flakes)
python -m pytest tests -q -p no:cacheprovider

echo.
echo [2/6] V9 Interceptor / external carrier
python -m pytest tests/test_v9_interceptor.py -q -p no:cacheprovider

echo.
echo [3/6] Checkpoint chain, commit protocol, external anchor rollback
python -m pytest tests/test_checkpoint_chain.py tests/test_checkpoint_commit.py tests/test_external_anchor_rollback.py -q -p no:cacheprovider

echo.
echo [4/6] V9 Active Analyst (embedding + tamper smoke tests)
python tests/test_v9_active_analyst.py

echo.
echo [5/6] Attack simulation V8 (5 vectors)
python tests/attack_simulator_v8.py

echo.
echo [6/6] Resilience benchmark V7 (5 quantitative tests)
python tests/resilience_benchmark_v7.py

echo.
echo V All tests completed!
echo View results and evidence limits in docs/THREAT_MODEL.md Section 12.
pause

"""Realistic Blue Team Signal Simulator API routes."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_incident_manager
from app.api.routes.findings import _to_finding_with_triage
from app.database.session import get_db
from app.models.auth import UserAccount
from app.schemas.actions import SimulateScenarioRequest, SimulatorScenarioRead
from app.schemas.triage import FindingWithTriageRead
from app.services.simulator import SIMULATOR_SCENARIOS, simulate_blue_team_scenario

router = APIRouter(prefix="/simulate", tags=["Blue Team Simulator"])


@router.get("/scenarios", response_model=list[SimulatorScenarioRead])
def list_simulator_scenarios(
    _user: UserAccount = Depends(get_current_user),
) -> list[SimulatorScenarioRead]:
    """Return the six deterministic Blue Team scenarios from the architecture diagram."""
    return [SimulatorScenarioRead(**item) for item in SIMULATOR_SCENARIOS]


@router.post("/run", response_model=FindingWithTriageRead, status_code=201)
def run_simulator_scenario(
    payload: SimulateScenarioRequest,
    _manager: UserAccount = Depends(require_incident_manager),
    db: Session = Depends(get_db),
) -> FindingWithTriageRead:
    """Fire one synthetic Blue Team signal, enrich, triage, log WORM register, and dispatch alerts."""
    try:
        finding = simulate_blue_team_scenario(db, payload.scenario_key)
        return _to_finding_with_triage(finding)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/run-all", response_model=list[FindingWithTriageRead], status_code=201)
def run_all_simulator_scenarios(
    _manager: UserAccount = Depends(require_incident_manager),
    db: Session = Depends(get_db),
) -> list[FindingWithTriageRead]:
    """Execute all six Blue Team scenarios sequentially to populate a complete demo pipeline."""
    results: list[FindingWithTriageRead] = []
    for scenario in SIMULATOR_SCENARIOS:
        finding = simulate_blue_team_scenario(db, scenario["key"])
        results.append(_to_finding_with_triage(finding))
    return results

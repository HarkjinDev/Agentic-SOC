import json
import sys
from pathlib import Path
root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
from soc.contracts import Event, Intent, Fact, WorkerResult
for model in (Event, Intent, Fact, WorkerResult):
    (root / 'contracts' / f'{model.__name__}.schema.json').write_text(
        json.dumps(model.model_json_schema(), indent=2) + '\n')

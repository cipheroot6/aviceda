
from logger import setup_logger
logger = setup_logger(__name__)

"""PyTorch CNN training (plan.md §6, Phase 3).

⚠ Runs on **Kaggle**, NOT locally — do not `pip install torch` in this venv.
Kaggle has torch preinstalled. Workflow:

    1. Push `ml/train.py` (+ `ml/gen-dataset.py`) to a Kaggle notebook.
    2. Run training there, then run `export.py` to produce `ml/model.onnx`.
    3. Download `model.onnx` and drop it into `backend/ml/` (committed).

The only locally-shipped ML artifact is `model.onnx` (onnxruntime).
"""

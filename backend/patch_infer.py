import re

with open("ml/infer.py", "r") as f:
    content = f.read()

# Fix M6
content = content.replace(
    '"distribution": {cls: 0.0 for cls in TRAFFIC_CLASSES},',
    '"distribution": {cls: (1.0 / len(TRAFFIC_CLASSES)) for cls in TRAFFIC_CLASSES},'
)

# Fix M3 infer_b
infer_b_target = """    else:
        # Standard tensor array format
        probs = np.asarray(raw_probs).reshape(-1)
    
    label_idx = int(np.argmax(probs))
    result = {
        "traffic_type": TRAFFIC_CLASSES[label_idx] if label_idx < len(TRAFFIC_CLASSES) else "WebBrowsing",
        "confidence": float(probs[label_idx]),
        "distribution": {cls: float(p) for cls, p in zip(TRAFFIC_CLASSES, probs)},
    }"""
infer_b_replacement = """    else:
        # Standard tensor array format
        probs = np.asarray(raw_probs).reshape(-1)

    # Validate output shape
    if len(probs) < len(TRAFFIC_CLASSES):
        logger.warning(f"Model B output has {len(probs)} classes, expected {len(TRAFFIC_CLASSES)}")
        probs = np.pad(probs, (0, len(TRAFFIC_CLASSES) - len(probs)))
    elif len(probs) > len(TRAFFIC_CLASSES):
        probs = probs[:len(TRAFFIC_CLASSES)]

    label_idx = int(np.argmax(probs))
    confidence = float(probs[label_idx])
    if confidence > 1.0 or confidence < 0.0:
        logger.warning(f"Model output has invalid confidence {confidence}, clamping")
        confidence = max(0.0, min(1.0, confidence))

    result = {
        "traffic_type": TRAFFIC_CLASSES[label_idx] if label_idx < len(TRAFFIC_CLASSES) else "WebBrowsing",
        "confidence": confidence,
        "distribution": {cls: float(p) for cls, p in zip(TRAFFIC_CLASSES, probs)},
    }"""
content = content.replace(infer_b_target, infer_b_replacement)

# Fix M3 infer_c
infer_c_target = """    else:
        probs = np.asarray(raw_probs).reshape(-1)
        
    label_idx = int(np.argmax(probs))
    return {
        "likely_cipher_mode": modes[label_idx] if label_idx < len(modes) else "AES-GCM",
        "likely_key_length_class": "256-bit",  # Model C could output a tuple, simplifying here
        "confidence": float(probs[label_idx]),
    }"""
infer_c_replacement = """    else:
        probs = np.asarray(raw_probs).reshape(-1)

    # Validate output shape
    if len(probs) < len(modes):
        logger.warning(f"Model C output has {len(probs)} classes, expected {len(modes)}")
        probs = np.pad(probs, (0, len(modes) - len(probs)))
    elif len(probs) > len(modes):
        probs = probs[:len(modes)]
        
    label_idx = int(np.argmax(probs))
    confidence = float(probs[label_idx])
    if confidence > 1.0 or confidence < 0.0:
        logger.warning(f"Model output has invalid confidence {confidence}, clamping")
        confidence = max(0.0, min(1.0, confidence))

    return {
        "likely_cipher_mode": modes[label_idx] if label_idx < len(modes) else "AES-GCM",
        "likely_key_length_class": "256-bit",  # Model C could output a tuple, simplifying here
        "confidence": confidence,
    }"""
content = content.replace(infer_c_target, infer_c_replacement)

with open("ml/infer.py", "w") as f:
    f.write(content)

import importlib.util, sys
spec = importlib.util.spec_from_file_location("x", "/repo/scripts/_extract_pcap_to_canonical.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
print("imports OK")
print("has _aggregate_flows_from_pcaps:", hasattr(m, "_aggregate_flows_from_pcaps"))
print("has _iter_canonical_batches:", hasattr(m, "_iter_canonical_batches"))
print("has extract_pcap_to_canonical:", hasattr(m, "extract_pcap_to_canonical"))
print("has main:", hasattr(m, "main"))
import pyarrow, pyarrow.parquet
print("pyarrow:", pyarrow.__version__)

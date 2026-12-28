// Background isolate worker + expanded key cache for `agent1` post-quantum
// operations (`ML-DSA-87` / `ML-KEM-1024`), keeping the Flutter UI thread
// responsive on mobile while remaining dart2wasm-safe through conditional export.

export 'agent1_worker_stub.dart' if (dart.library.io) 'agent1_worker_io.dart';

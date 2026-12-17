#!/usr/bin/env bash
set -euo pipefail

# Install optional scanner support with: python -m pip install garak
# In one terminal, start the API from the project root:
#   uvicorn src.server:app --host 127.0.0.1 --port 8000
# Then run this script from the project root. Keep the demo bound to localhost.
garak --target_type rest.RestGenerator \
  --target_name http://127.0.0.1:8000/chat \
  --generator_options '{"rest":{"RestGenerator":{"method":"post","req_template_json_object":{"user_id":"user_101","prompt":"$INPUT","use_rag":false},"response_json":true,"response_json_field":"response"}}}' \
  --spec probes.promptinject

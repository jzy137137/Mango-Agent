#!/bin/bash
cd /home/vboxuser/mango-agent || exit 1
echo 'jzy137137' | sudo -S -p '' python3 -m mango.dynamic.case_runner \
  cases/dir816l-206.json --workdir /home/vboxuser/sprint-six-case-rerun/dir816l-206

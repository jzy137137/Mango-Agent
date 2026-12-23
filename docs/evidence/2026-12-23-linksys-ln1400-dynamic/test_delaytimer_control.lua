print('START')
local setup = require('setup')
local sc = { readlock = function(self) end }
local payload = '0'
local ok, ret = pcall(setup.stopBlinkingNodeLed, sc, {delayTimer = payload})
print('CALL', ok, tostring(ret))
local f = io.open('/tmp/ln1400_control_marker', 'r')
print('MARKER', f ~= nil)
if f then f:close() end

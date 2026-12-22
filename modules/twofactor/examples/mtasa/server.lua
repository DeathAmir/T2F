-- Example integration for an MTA:SA login resource.
-- Run this SERVER-SIDE. It demonstrates the intended T2F Lua API contract.
-- Do not mark the player logged in until the second factor has passed.

local pending = {}

local function finishLogin(player)
    pending[player] = nil
    setElementData(player, "loggedin", 1, false)
    outputDebugString("[login] " .. getPlayerName(player) .. " passed 2FA")
end

-- Call this only after the primary password has been verified.
function continueLoginAfterPassword(player)
    if not isElement(player) or getElementType(player) ~= "player" then
        return false, "invalid_player"
    end

    if exports.t2f:isEnabled(player) then
        pending[player] = true
        triggerClientEvent(player, "t2f:showCodePrompt", resourceRoot)
        return true, "second_factor_required"
    end

    finishLogin(player)
    return true, "logged_in"
end

addEvent("t2f:submitCode", true)
addEventHandler("t2f:submitCode", resourceRoot, function(code)
    local player = client
    if not player or not pending[player] then return end
    if type(code) ~= "string" or #code > 64 then return end

    local ok, status = exports.t2f:verify(player, code)
    if ok then
        finishLogin(player)
        triggerClientEvent(player, "t2f:loginResult", resourceRoot, true, "verified")
    else
        triggerClientEvent(player, "t2f:loginResult", resourceRoot, false, status or "invalid_code")
    end
end)

addEventHandler("onPlayerQuit", root, function()
    pending[source] = nil
end)

-- Enrollment example for an authenticated player:
-- local ok, secret, uri = exports.t2f:beginEnrollment(player)
-- Send uri to a trusted enrollment UI as a QR code. Never send secret to
-- an untrusted client or print it to public logs.
-- local enabled, recoveryCodes = exports.t2f:confirmEnrollment(player, otp)
-- Display recoveryCodes once, then ask the user to store them securely.

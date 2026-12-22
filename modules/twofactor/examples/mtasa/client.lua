-- Minimal client-side test prompt. This only sends the code to the server;
-- the server remains responsible for verification and login state.
addEvent("t2f:showCodePrompt", true)
addEventHandler("t2f:showCodePrompt", resourceRoot, function()
    outputChatBox("Two-factor code required. Use /t2fcode 123456", 255, 220, 80)
end)

addCommandHandler("t2fcode", function(_, code)
    if not code then
        outputChatBox("Usage: /t2fcode 123456", 255, 180, 80)
        return
    end
    triggerServerEvent("t2f:submitCode", resourceRoot, code)
end)

addEvent("t2f:loginResult", true)
addEventHandler("t2f:loginResult", resourceRoot, function(ok, message)
    outputChatBox(ok and "2FA verified." or ("2FA failed: " .. tostring(message)),
        ok and 80 or 255, ok and 220 or 80, 80)
end)

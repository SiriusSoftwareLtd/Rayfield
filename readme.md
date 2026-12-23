https://docs.sirius.menu/rayfield
https://sirius.menu/products/rayfield
https://developer.sirius.menu/
https://roscripts.io/ (scripts built with Rayfield)

[![rayfield](https://user-images.githubusercontent.com/77512805/197843157-3485a6e4-7b18-4372-8277-f3a2e7bd0317.png)](https://sirius.menu/discord)

## Analytics and privacy

On a share of runs, chosen by Sirius's server, Rayfield loads SIA (`sia.lua`), which counts how the window is used. It sends those counts about once a minute after the window opens, then every five minutes, and when the window closes. They contain:

- your Roblox user ID, which the server replaces with a keyed hash before storing anything
- for each element, its name, type and tab, how often you used it, and where toggles and sliders were left. Element and tab names are the script's own words, sent with rich text, player names and numbers taken out on your device
- how long the window was open, your device type, screen size range, locale and executor, the game and its version, callback error counts and frame rate
- if you are kicked, the error code and the message with numbers and player names removed

Anything you type is never sent. The full list is in the privacy policy.

### Turning it off

If your executor can save files, open the Rayfield Settings tab in any Rayfield window and switch off **Usage analytics**. The choice is saved in `Rayfield/settings.rfld` and applies to every Rayfield script. Turning it off mid-session also stops anything already queued.

If your executor can't save files, Rayfield has no Settings tab. Run this before the script instead, or put it in your executor's autoexec folder:

```lua
getgenv().RAYFIELD_ANALYTICS = false
```

This works on any executor and overrides the setting for as long as it's set. Either way, while analytics is off Rayfield doesn't download SIA at all, and nothing is sent.

### For script developers

Set this before loading Rayfield to turn analytics off for everyone who runs your script:

```lua
getgenv().DISABLE_RAYFIELD_REQUESTS = true
```

It forces the setting off and stops SIA being fetched. Rayfield still downloads its icon set from GitHub.

Remote modules are loaded from a pinned commit (`RAYFIELD_COMMIT` at the top of `source.lua`), not from a branch.

Privacy policy: https://sirius.menu/privacy

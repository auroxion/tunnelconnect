# App and tray icons

Concept 3, "tunnel portal", from the FigCraft set (five concepts drawn in
FigCraft, each a single-colour mark so the connection state can be carried by
colour alone).

| Path | What it is |
| --- | --- |
| `hicolor/<size>x<size>/apps/dev.tunnelconnect.App.png` | launcher and window icon, every size |
| `dev.tunnelconnect.App.png`, `.ico` | the 256 px tile and the Windows icon |
| `dev.tunnelconnect.App.svg` | the mono mark as a vector, for the desktop entry and the AppImage |
| `tray/<state>/icon-{16,24,32}.png` | the tray mark per state, as exported |

State colours are baked into the tray files by the designer: idle `#9AA3AE`,
connecting `#F0A32A`, connected `#2FBF71`, failed `#E5484D`. The app does not
tint them; it loads the file for the state it is in.

The launcher and window icon is the designer's dark rounded tile rather than the
white `mono` mark: the mono mark is white on transparency and disappears on a
light background, which is visible in their own launcher mock. Everything else
uses the mark exactly as exported.

# Sift demo GIF
# Generate with: vhs docs/assets/demo.tape

Output docs/assets/demo.gif

Set Shell "bash"
Set FontSize 18
Set Width 1400
Set Height 760
Set Padding 24
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms

Hide
Type "export PATH=/tmp/sift-smoke:$PATH && cd /tmp && rm -f demo-cert.json"
Enter
Show

Type "sift demo --out demo-cert.json"
Enter
Sleep 7s

Type "sift verify demo-cert.json"
Enter
Sleep 4s

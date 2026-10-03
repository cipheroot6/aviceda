import urllib.request
import re
import os

def download_google_font(family, outfile):
    url = f"https://fonts.googleapis.com/css2?family={family}:wght@100..900&display=swap"
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
    css = urllib.request.urlopen(req).read().decode('utf-8')
    
    # We want the latin subset, which is usually the last one or explicitly marked
    # Let's find the woff2 url in the latin block
    blocks = css.split('/* latin */')
    if len(blocks) > 1:
        latin_block = blocks[1].split('}')[0]
        match = re.search(r'url\((https://[^)]+\.woff2)\)', latin_block)
        if match:
            font_url = match.group(1)
            print(f"Downloading {family} from {font_url}...")
            urllib.request.urlretrieve(font_url, outfile)
            print(f"Saved to {outfile}")
            return
    print(f"Could not find latin subset for {family}")

os.makedirs('public/fonts', exist_ok=True)
download_google_font('Inter', 'public/fonts/inter-variable.woff2')
download_google_font('JetBrains+Mono', 'public/fonts/jetbrains-mono-variable.woff2')


#!/usr/bin/env bash

# CyberBro CLI Installer for Bash Shell
# This script installs the cyberbrocli tool and sets up the environment

set -e

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install_dir="$HOME/.local/bin"
config_dir="$HOME/.config/cyberbrocli"

echo "CyberBro CLI Installer"
echo "======================"
echo ""

# Check if uv is installed
if ! command -v uv &> /dev/null; then
    echo "ERROR: 'uv' is not installed."
    echo "Please install uv first: https://github.com/astral-sh/uv"
    exit 1
fi

echo "Found uv package manager"

# Create install directory if it doesn't exist
if [ ! -d "$install_dir" ]; then
    echo "Creating install directory: $install_dir"
    mkdir -p "$install_dir"
fi

# Create config directory if it doesn't exist
if [ ! -d "$config_dir" ]; then
    echo "Creating config directory: $config_dir"
    mkdir -p "$config_dir"
fi

# Copy config.ini to config directory if it doesn't exist
if [ ! -f "$config_dir/config.ini" ]; then
    echo "Installing default config file"
    cp "$script_dir/config.ini" "$config_dir/config.ini"
    echo "   Config file: $config_dir/config.ini"
else
    echo "WARNING: Config file already exists, skipping: $config_dir/config.ini"
fi

# Install dependencies using uv
echo "Installing Python dependencies..."
cd "$script_dir"
uv sync

# Create wrapper script
wrapper_path="$install_dir/cyberbrocli"
echo "Creating wrapper script: $wrapper_path"

cat > "$wrapper_path" << EOF
#!/usr/bin/env bash
# CyberBro CLI wrapper script

script_dir="$script_dir"
config_file="$config_dir/config.ini"

# Save current directory, run the script, then return
original_dir="\$PWD"
cd "\$script_dir" || exit 1
uv run python3 cyberbrocli.py --config "\$config_file" -C "\$original_dir" "\$@"
EOF

chmod +x "$wrapper_path"

echo ""
echo "Installation complete!"
echo ""
echo "Configuration:"
echo "  Config file: $config_dir/config.ini"
echo "  Edit this file to configure the CyberBro API URL and enable/disable modules"
echo ""
echo "Usage:"
echo "  cyberbrocli <IOC>"
echo "  cyberbrocli 1.1.1.1"
echo "  cyberbrocli malware.exe --exclude virustotal"
echo "  cyberbrocli example.com --url http://cyberbro.example.com/api/"
echo ""

# Check if install_dir is in PATH
if [[ ":$PATH:" != *":$install_dir:"* ]]; then
    echo "WARNING: $install_dir is not in your PATH"
    echo ""
    echo "To add it, add this to your ~/.bashrc or ~/.bash_profile:"
    echo "  export PATH=\"$install_dir:\$PATH\""
    echo ""
else
    echo "$install_dir is already in your PATH"
    echo "You can now run: cyberbrocli --help"
    echo ""
fi

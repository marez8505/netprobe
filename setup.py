"""
NetProbe setup.py

Installation:
    pip install .             # Install
    pip install -e .          # Editable/development install
    pip install .[dev]        # With development dependencies
"""

from setuptools import setup, find_packages
from pathlib import Path

# Read long description from README
long_description = (Path(__file__).parent / "README.md").read_text(encoding="utf-8")

setup(
    name="netprobe",
    version="1.0.0",
    author="marez8505",
    author_email="",
    description="Network Traffic Analysis & Malicious Pattern Detection",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/marez8505/NetProbe",
    license="MIT",
    packages=find_packages(exclude=["tests*", "sample_captures*"]),
    package_data={
        "netprobe": ["../signatures/*.json"],
    },
    include_package_data=True,
    python_requires=">=3.8",
    install_requires=[
        "jinja2>=3.0.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.0.0",
            "pytest-cov>=4.0.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "netprobe=netprobe.main:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Information Technology",
        "Intended Audience :: Education",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: System :: Networking :: Monitoring",
        "Topic :: Scientific/Engineering :: Information Analysis",
    ],
    keywords=[
        "network forensics", "packet analysis", "PCAP", "security",
        "malware detection", "C2 detection", "DNS tunneling", "DFIR",
        "network monitoring", "threat detection", "cybersecurity",
    ],
    project_urls={
        "Bug Reports": "https://github.com/marez8505/NetProbe/issues",
        "Source": "https://github.com/marez8505/NetProbe",
    },
)

# Camera person-presence detector (HUMAN_PRESENCE)

Standalone OpenCV DNN (MobileNet-SSD) person detector. Captures one frame from
the Raspberry Pi camera and reports whether a person is present, as a line a C
endpoint can parse:

    PERSON present=<0|1> count=<n> confidence=<max, 3dp>

## What a HUMAN_PRESENCE pass means

The robot example (`entity/c/examples/physical_presence/robot.c`) uses
HUMAN_PRESENCE as a safety check: its action may proceed only when **no**
person is detected (`present=0`), and a detected person fails the check.

The detector cannot tell an empty scene from one it cannot see: a covered lens
or a dark or badly exposed frame also reads as `present=0`, so the check passes.
This is a known limitation; keep the camera's view clear and lit.

## Setup (Raspberry Pi)

Run these from `entity/python/human_presence/`; `detect.py` looks for the model
files in `models/` next to it.

    sudo apt-get install -y python3-opencv
    mkdir -p models && cd models
    curl -fsSLO https://raw.githubusercontent.com/djmv/MobilNet_SSD_opencv/master/MobileNetSSD_deploy.prototxt
    curl -fsSLO https://raw.githubusercontent.com/djmv/MobilNet_SSD_opencv/master/MobileNetSSD_deploy.caffemodel

## Use

From `entity/python/human_presence/`:

    python3 detect.py --capture                 # capture + detect
    python3 detect.py --image frame.jpg         # run on an existing image
    python3 detect.py --capture --min-confidence 0.6

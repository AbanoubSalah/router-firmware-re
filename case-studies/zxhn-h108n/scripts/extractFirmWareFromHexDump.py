"""
Name:         extractFirmWareFromHexDump.py
Description:  Extract firmware dump from hex dump from "d" command used in bootloader command-
              line
Author:       Abanoub Salah
Version:      1.0.0
Dependencies: -
License:      MIT
"""

import re
import argparse

def main():
    parser = argparse.ArgumentParser(description='Extract Firmware from hex dump')
    parser.add_argument("--infile", default='uart.log', help='Text dump file path')
    parser.add_argument("--outfile", default='firmware_dump.bin', help='Firmware dump file path')

    args = parser.parse_args()

    rawLines = ''
    try:
        with open(args.infile, 'r') as fl:
            rawLines = fl.read()
    except Exception as e:
        print(f'{e}')
        exit(1)

    print('Extracting bytes from hex dump...')

    # Expects lines in the form: "Address: 16-bytes_separated_by_space ascii_representation"
    # i.e. Captures 16 bytes on each line separated by space
    # e.x.: 0x80000000: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 ................
    hexLines = re.findall(r'(([0-9a-fA-F]{2} ){16})', rawLines)

    binBlob = b''.join([bytes.fromhex(i[0]) for i in hexLines])

    if not binBlob:
        print('Error: Didn\'t find any byte(s) present')
        exit(1)

    print(f'Extracted: {len(binBlob)} Bytes.')
    with open(args.outfile, 'wb') as fl:
        fl.write(binBlob)
        print(f'Wrote hex dump "{args.infile}" as binary blob to "{args.outfile}".')
        exit(0)
    print('Error writing binary blob to file')

if __name__ == '__main__':
    main()

# ZFlashCli

> [!WARNING]
> **This is an independent open-source project — NOT affiliated with Nikon Corporation.**
>
> - 100% original code written by AI agents
> - Uses NO exploits or Nikon code/keys; relies solely on the camera's unprotected service boot mode via CFB/SD card.
> - Provided strictly for educational purposes,
> - This software is provided "AS IS", with NO warranty.
> - Although designed to minimize risk, permanent camera damage ("bricking") is still possible and may void your warranty.

The command-line tool that talks to a Nikon Z camera running
[ZFlashCore](https://github.com/AnyZcam/ZFlashCore) over USB. The
[ZFlashKit](https://github.com/AnyZcam/ZFlashKit) app uses it for you, so
most people never need to run it themselves.

## Get it

Install [Go](https://go.dev/dl/), then:

```sh
go build -o ZFlashCli .
```

## Use it

Start the camera from its ZFlashCore memory card, connect it with a USB
cable, then:

```sh
./ZFlashCli hello                       # is the camera there?
./ZFlashCli install example.zplugin     # install a plugin
./ZFlashCli revert                      # remove it again
./ZFlashCli help                        # every command
```

On a Mac, add `--tty /dev/cu.usbmodem…`; on Windows, `--tty COM3` (the
camera's port).

## More

- [docs/GUIDE-PRODUCTION.md](docs/GUIDE-PRODUCTION.md): the full guide
- [docs/GUIDE-DEV.md](docs/GUIDE-DEV.md): for developer builds of ZFlashCore

## License

Free to use and share, not for commercial use ([CC BY-NC-SA 4.0](LICENSE)).

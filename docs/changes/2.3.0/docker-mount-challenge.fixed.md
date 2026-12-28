A Docker push that asks to mount a layer from another image was told to get a
registry token for the image it pushes to, but not for the one the layer comes
from. Clients that ask for no more than that, such as `dotnet publish` with
the .NET SDK's container support, never got to mount: they downloaded the base
image's layers and uploaded them again. The challenge now names both images.

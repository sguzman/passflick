{ lib, rustPlatform, pkg-config, makeWrapper, libglvnd, wayland, libxkbcommon,
  libx11, libxcursor, libxi, libxrandr, libxinerama, libxext, libxcb,
  vaultwardenPreview ? false }:
let
  graphics = [ libglvnd wayland libxkbcommon libx11 libxcursor libxi libxrandr libxinerama libxext libxcb ];
in rustPlatform.buildRustPackage {
  pname = "passflick";
  version = "0.1.0";
  src = lib.cleanSource ./.;
  cargoLock.lockFile = ./Cargo.lock;
  buildFeatures = lib.optional vaultwardenPreview "vaultwarden-preview";
  nativeBuildInputs = [ pkg-config makeWrapper ];
  buildInputs = graphics;
  postFixup = ''
    wrapProgram "$out/bin/passflick" \
      --prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath graphics}
  '';
  meta = {
    description = "Linux read-only password picker";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
    mainProgram = "passflick";
  };
}

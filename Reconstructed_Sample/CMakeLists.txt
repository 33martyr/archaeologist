cmake_minimum_required(VERSION 3.20)
project(ReconstructedProject LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(ReconstructedSDK STATIC
    src/CRenderer.cpp
    src/CWeaponSystem.cpp
    src/CEntity.cpp
    src/CActor.cpp
    src/CPlayer.cpp
    src/CNPC.cpp
    src/CPlayerController.cpp
    src/CEntityManager.cpp
    src/IRenderable.cpp
    src/ISerializable.cpp
    src/CStaticMeshComponent.cpp
    src/CDiamondResource.cpp
    src/CStreamReader.cpp
    src/CStreamWriter.cpp
    src/CBinaryArchive.cpp
)
target_include_directories(ReconstructedSDK PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")

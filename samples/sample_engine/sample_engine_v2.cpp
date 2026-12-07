#include <cstdint>
#include <intrin.h>

namespace Engine {

static volatile const char* g_LastDiagTrace = nullptr;

// NEW in Version 2.0 (simulates v1.5.0 release adding telemetry & integrity monitoring subsystem)
class CTelemetryService {
public:
    explicit CTelemetryService(uint32_t sessionKey)
        : m_sessionKey(sessionKey), m_eventsDispatched(0), m_lastTickTimestamp(0) {
        g_LastDiagTrace = "[Telemetry] Initialized session telemetry pipeline";
    }

    virtual ~CTelemetryService() = default;

    virtual uint64_t RecordHeartbeat(uint32_t eventCode) {
        g_LastDiagTrace = "[Telemetry] Uploading frame heartbeat metrics";
        m_lastTickTimestamp = __rdtsc();
        ++m_eventsDispatched;
        return m_lastTickTimestamp ^ (static_cast<uint64_t>(m_sessionKey ^ eventCode) * 0x100000001B3ull);
    }

    virtual uint32_t GetDispatchedCount() const {
        return m_eventsDispatched;
    }

private:
    uint32_t m_sessionKey;
    uint32_t m_eventsDispatched;
    uint64_t m_lastTickTimestamp;
};

class CRenderer {
public:
    CRenderer(int32_t w, int32_t h)
        : m_viewportWidth(w), m_viewportHeight(h), m_gamma(2.2f), m_frameCounter(0) {
        g_LastDiagTrace = "RenderPipeline::InitDevice(dx11)";
    }

    virtual ~CRenderer() = default;

    virtual void BeginFrame(int32_t width, int32_t height) {
        g_LastDiagTrace = "RenderPipeline::BeginShadowPass";
        m_viewportWidth = width;
        m_viewportHeight = height;
        ++m_frameCounter;
    }

    virtual float GetGamma() const { return m_gamma; }
    virtual void SetGamma(float g) { m_gamma = g; }

protected:
    int32_t  m_viewportWidth;
    int32_t  m_viewportHeight;
    float    m_gamma;
    uint64_t m_frameCounter;
};

// MODIFIED in v2: Added virtual slot `ReloadMagazine` (VTable grows 3 -> 4 slots: ABI-breaking!)
class CWeaponSystem {
public:
    explicit CWeaponSystem(int32_t startAmmo)
        : m_ammoCount(startAmmo), m_fireRateCooldown(0.12f), m_baseDamage(35.0f), m_reloadCount(0) {
        g_LastDiagTrace = "WeaponSystem::InitializeLoadout";
    }

    virtual ~CWeaponSystem() = default;

    virtual bool FirePrimary(float deltaTime) {
        g_LastDiagTrace = "WeaponSystem::FirePrimary";
        m_fireRateCooldown -= deltaTime;
        if (m_ammoCount > 0 && m_fireRateCooldown <= 0.0f) {
            --m_ammoCount;
            m_fireRateCooldown = 0.12f;
            return true;
        }
        return false;
    }

    virtual int32_t GetAmmoCount() const { return m_ammoCount; }

    virtual int32_t ReloadMagazine(int32_t clipSize) {
        g_LastDiagTrace = "WeaponSystem::ReloadMagazine";
        m_ammoCount = clipSize;
        ++m_reloadCount;
        return m_reloadCount;
    }

private:
    int32_t m_ammoCount;
    float   m_fireRateCooldown;
    float   m_baseDamage;
    int32_t m_reloadCount;
};

class CEntity {
public:
    explicit CEntity(int32_t id)
        : m_entityFlags(0x1001ull), m_entityId(id), m_isActive(true) {}

    virtual ~CEntity() = default;

    virtual void Update(float deltaTime) {
        if (deltaTime > 0.0f && m_isActive) {
            ++m_entityFlags;
        }
    }

    virtual int32_t GetEntityId() const { return m_entityId; }
    virtual bool IsActive() const { return m_isActive; }

protected:
    uint64_t m_entityFlags;
    int32_t  m_entityId;
    bool     m_isActive;
};

class CActor : public CEntity {
public:
    CActor(int32_t id, float x, float y, float z)
        : CEntity(id), m_posX(x), m_posY(y), m_posZ(z) {}

    ~CActor() override = default;

    void Update(float deltaTime) override {
        CEntity::Update(deltaTime);
        m_posX += deltaTime * 0.5f;
    }

    virtual void SetPosition(float x, float y, float z) {
        m_posX = x;
        m_posY = y;
        m_posZ = z;
    }

protected:
    float m_posX;
    float m_posY;
    float m_posZ;
};

// MODIFIED in v2: Added `double m_shieldArmor` (sizeof grows 0x50 -> 0x58: ABI-breaking!)
class CPlayer : public CActor {
public:
    CPlayer(int32_t entityId, int32_t playerId, CRenderer* renderer)
        : CActor(entityId, 0.0f, 10.0f, 0.0f),
          m_health(100.0f),
          m_movementSpeed(7.5f),
          m_playerId(playerId),
          m_spawnTimeSeconds(12.25),
          m_renderer(renderer),
          m_weaponSystem(new CWeaponSystem(30)),
          m_shieldArmor(50.0) {}

    ~CPlayer() override = default;

    void Update(float deltaTime) override {
        CActor::Update(deltaTime);
        m_spawnTimeSeconds += static_cast<double>(deltaTime);
        m_posZ += m_movementSpeed * deltaTime;
        if (m_weaponSystem) {
            if (!m_weaponSystem->FirePrimary(deltaTime)) {
                m_weaponSystem->ReloadMagazine(30);
            }
        }
    }

    virtual void Render() {
        if (m_renderer && m_health > 0.0f) {
            m_renderer->BeginFrame(1920, 1080);
        }
    }

    virtual float ApplyDamage(float amount) {
        if (m_shieldArmor > 0.0) {
            m_shieldArmor -= static_cast<double>(amount) * 0.5;
        }
        m_health -= amount * 0.5f;
        if (m_health < 0.0f) m_health = 0.0f;
        return m_health;
    }

    virtual int32_t GetPlayerId() const { return m_playerId; }

private:
    float          m_health;
    float          m_movementSpeed;
    int32_t        m_playerId;
    double         m_spawnTimeSeconds;
    CRenderer*     m_renderer;
    CWeaponSystem* m_weaponSystem;
    double         m_shieldArmor;
};

class CNPC : public CActor {
public:
    CNPC(int32_t id, int32_t faction)
        : CActor(id, 5.0f, 0.0f, 5.0f), m_factionId(faction), m_aggroRadius(25.0f) {}

    ~CNPC() override = default;

    void Update(float deltaTime) override {
        CActor::Update(deltaTime);
        m_aggroRadius += deltaTime * 0.01f;
    }

    virtual int32_t GetFactionId() const { return m_factionId; }

private:
    int32_t m_factionId;
    float   m_aggroRadius;
};

class CPlayerController {
public:
    explicit CPlayerController(CPlayer* target)
        : m_controlledPlayer(target), m_yawDegrees(0.0f), m_pitchDegrees(0.0f) {
        g_LastDiagTrace = "PlayerController::PossessPawn";
    }

    virtual ~CPlayerController() = default;

    virtual void ProcessInput(float yawDelta, float dt) {
        m_yawDegrees += yawDelta;
        if (m_controlledPlayer) {
            m_controlledPlayer->Update(dt);
        }
    }

private:
    CPlayer* m_controlledPlayer;
    float    m_yawDegrees;
    float    m_pitchDegrees;
};

// MODIFIED in v2: Spawns & composes new `CTelemetryService*` (`sizeof` grows 0x28 -> 0x30)
class CEntityManager {
public:
    explicit CEntityManager(CRenderer* sharedRenderer)
        : m_renderer(sharedRenderer),
          m_localPlayer(nullptr),
          m_controller(nullptr),
          m_telemetry(new CTelemetryService(0xA5A50001u)),
          m_spawnedCount(0) {
        g_LastDiagTrace = "[EntityManager] Initialized world registry v2 + telemetry";
    }

    virtual ~CEntityManager() = default;

    virtual CPlayer* SpawnLocalPlayer(int32_t playerId) {
        g_LastDiagTrace = "[EntityManager] Spawning local CPlayer & CPlayerController";
        m_localPlayer = new CPlayer(100 + m_spawnedCount, playerId, m_renderer);
        m_controller = new CPlayerController(m_localPlayer);
        if (m_telemetry) {
            m_telemetry->RecordHeartbeat(0x100u);
        }
        ++m_spawnedCount;
        return m_localPlayer;
    }

    virtual CNPC* SpawnAIActor(int32_t faction) {
        g_LastDiagTrace = "[EntityManager] Spawning AI CNPC";
        auto* npc = new CNPC(200 + m_spawnedCount, faction);
        ++m_spawnedCount;
        return npc;
    }

    virtual void TickWorld(float dt) {
        if (m_controller) {
            m_controller->ProcessInput(1.5f, dt);
        }
        if (m_telemetry) {
            m_telemetry->RecordHeartbeat(0x200u);
        }
    }

private:
    CRenderer*         m_renderer;
    CPlayer*           m_localPlayer;
    CPlayerController* m_controller;
    CTelemetryService* m_telemetry;
    int32_t            m_spawnedCount;
};

static CEntityManager* g_WorldEntityManager = nullptr;

class IRenderable {
public:
    virtual ~IRenderable() = default;
    virtual void DrawMesh(int32_t renderPass) = 0;
};

class ISerializable {
public:
    virtual ~ISerializable() = default;
    virtual uint64_t ComputeStateHash() const = 0;
};

class CStaticMeshComponent : public CEntity, public IRenderable, public ISerializable {
public:
    CStaticMeshComponent(int32_t id, uint32_t meshAssetId)
        : CEntity(id), m_meshAssetId(meshAssetId), m_lodBias(1.0f), m_castShadows(true) {}

    ~CStaticMeshComponent() override = default;

    void DrawMesh(int32_t renderPass) override {
        if (m_castShadows && renderPass >= 0) {
            m_lodBias = static_cast<float>(renderPass) * 0.25f;
        }
    }

    uint64_t ComputeStateHash() const override {
        return ((static_cast<uint64_t>(m_meshAssetId) << 16) ^ m_entityFlags) * 0x100000001B3ull;
    }

private:
    uint32_t m_meshAssetId;
    float    m_lodBias;
    bool     m_castShadows;
};

class CDiamondResource {
public:
    CDiamondResource() : m_resourceVersion(2) {}
    virtual ~CDiamondResource() = default;
    virtual uint32_t GetResourceVersion() const { return m_resourceVersion; }

protected:
    uint32_t m_resourceVersion;
};

class CStreamReader : public virtual CDiamondResource {
public:
    CStreamReader() : m_readOffset(0) {}
    ~CStreamReader() override = default;
    virtual int32_t ReadBytes(int32_t count) {
        m_readOffset += count;
        return m_readOffset;
    }

protected:
    int32_t m_readOffset;
};

class CStreamWriter : public virtual CDiamondResource {
public:
    CStreamWriter() : m_writeOffset(0) {}
    ~CStreamWriter() override = default;
    virtual int32_t WriteBytes(int32_t count) {
        m_writeOffset += count;
        return m_writeOffset;
    }

protected:
    int32_t m_writeOffset;
};

class CBinaryArchive : public CStreamReader, public CStreamWriter {
public:
    CBinaryArchive() : m_archiveCapacity(8192) {}
    ~CBinaryArchive() override = default;
    virtual uint64_t GetCapacity() const { return m_archiveCapacity; }

private:
    uint64_t m_archiveCapacity;
};

} // namespace Engine

extern "C" {

__declspec(dllexport) void* BootSampleEngine(int32_t width, int32_t height) {
    auto* renderer = new Engine::CRenderer(width, height);
    Engine::g_WorldEntityManager = new Engine::CEntityManager(renderer);
    auto* player = Engine::g_WorldEntityManager->SpawnLocalPlayer(1);
    Engine::g_WorldEntityManager->SpawnAIActor(2);
    Engine::g_WorldEntityManager->TickWorld(0.016f);
    if (player) {
        player->ApplyDamage(12.5f);
        player->Render();
    }
    return Engine::g_WorldEntityManager;
}

__declspec(dllexport) void* CreateSampleMeshComponent(int32_t id, uint32_t meshId) {
    auto* comp = new Engine::CStaticMeshComponent(id, meshId);
    comp->DrawMesh(2);
    return comp;
}

__declspec(dllexport) void* CreateSampleArchive() {
    auto* arch = new Engine::CBinaryArchive();
    arch->ReadBytes(64);
    arch->WriteBytes(128);
    return arch;
}

__declspec(dllexport) void DestroySampleEntity(void* entityPtr) {
    delete static_cast<Engine::CEntity*>(entityPtr);
}

} // extern "C"

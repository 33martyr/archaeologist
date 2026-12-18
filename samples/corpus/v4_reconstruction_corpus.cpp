// Ground-truth C++20 Reconstruction Corpus for Archaeologist v4 (`V4ReconCorpus.dll`).
// Exercises:
//  1. Class member compound assignment (`this->health += amount`)
//  2. Conditional `if / else` branching
//  3. `while` loop accumulation
//  4. `switch / case` dispatch
//  5. Free exported C++ functions with arithmetic, locals, and pointers

#include <cstdint>

namespace v4corpus {

class CCombatActor {
public:
    CCombatActor(int32_t initial_hp, float initial_armor)
        : health_(initial_hp), armor_(initial_armor), score_(0) {}

    virtual ~CCombatActor() = default;

    // Classic target pattern: `this->health_ += amount;`
    virtual void ApplyHealthDelta(int32_t amount) {
        health_ += amount;
    }

    // Conditional branching with field update
    virtual int32_t ClampHealth(int32_t max_hp) {
        if (health_ > max_hp) {
            health_ = max_hp;
        } else if (health_ < 0) {
            health_ = 0;
        }
        return health_;
    }

    // While loop accumulation
    virtual int32_t SumRange(int32_t count) {
        int32_t acc = score_;
        int32_t i = 0;
        while (i < count) {
            acc += (i * 3) + 1;
            ++i;
        }
        score_ = acc;
        return acc;
    }

    // Switch dispatch
    virtual int32_t SelectMode(uint32_t mode, int32_t x) {
        switch (mode) {
            case 0:  return x + health_;
            case 1:  return x - health_;
            case 2:  return (x * 5) ^ score_;
            case 3:  return (x << 2) + 7;
            default: return score_;
        }
    }

private:
    int32_t health_;
    float   armor_;
    int32_t score_;
};

} // namespace v4corpus

extern "C" __declspec(dllexport) int32_t ComputeWeightedSum(int32_t a, int32_t b, int32_t weight) {
    int32_t res = (a + b) * weight;
    if (res > 1000) {
        res -= 100;
    } else {
        res += 10;
    }
    return res;
}

extern "C" __declspec(dllexport) int32_t RunV4Corpus(int32_t delta, uint32_t mode) {
    auto* actor = new v4corpus::CCombatActor(100, 25.0f);
    actor->ApplyHealthDelta(delta);
    int32_t hp = actor->ClampHealth(200);
    int32_t s = actor->SumRange(8);
    int32_t m = actor->SelectMode(mode, hp);
    delete actor;
    return ComputeWeightedSum(hp, s, 2) ^ m;
}

import { useRef } from 'react'
import { Canvas, useFrame } from '@react-three/fiber'
import { Float, OrbitControls, Sphere, Torus } from '@react-three/drei'
import * as THREE from 'three'

interface ShieldSceneProps {
  hasThreats: boolean
}

function CoreShield({ hasThreats }: ShieldSceneProps) {
  const outerRef = useRef<THREE.Mesh>(null)
  const ring1Ref = useRef<THREE.Mesh>(null)
  const ring2Ref = useRef<THREE.Mesh>(null)

  useFrame((_, delta) => {
    if (outerRef.current) {
      outerRef.current.rotation.y += delta * 0.4
    }
    if (ring1Ref.current) {
      ring1Ref.current.rotation.z += delta * 0.5
      ring1Ref.current.rotation.x += delta * 0.2
    }
    if (ring2Ref.current) {
      ring2Ref.current.rotation.y -= delta * 0.6
      ring2Ref.current.rotation.z -= delta * 0.25
    }
  })

  const primaryColor = hasThreats ? '#FF7777' : '#7357E8'
  const accentColor = hasThreats ? '#FFAA55' : '#20BFA9'

  return (
    <Float speed={2} rotationIntensity={0.35} floatIntensity={0.6}>
      <group>
        {/* Central icosahedron core */}
        <mesh ref={outerRef}>
          <icosahedronGeometry args={[1.15, 1]} />
          <meshStandardMaterial
            color={primaryColor}
            wireframe
            emissive={primaryColor}
            emissiveIntensity={0.45}
          />
        </mesh>

        {/* Inner glowing sphere */}
        <Sphere args={[0.68, 32, 32]}>
          <meshStandardMaterial
            color={accentColor}
            roughness={0.2}
            metalness={0.6}
            emissive={accentColor}
            emissiveIntensity={0.25}
          />
        </Sphere>

        {/* Orbiting security rings */}
        <Torus ref={ring1Ref} args={[1.65, 0.025, 16, 64]} rotation={[Math.PI / 3, 0, 0]}>
          <meshStandardMaterial color="#9867F5" emissive="#9867F5" emissiveIntensity={0.5} />
        </Torus>

        <Torus ref={ring2Ref} args={[1.95, 0.02, 16, 64]} rotation={[-Math.PI / 4, Math.PI / 5, 0]}>
          <meshStandardMaterial color="#38BDF8" emissive="#38BDF8" emissiveIntensity={0.5} />
        </Torus>

        {/* Orbiting network nodes */}
        {[
          [1.65, 0.4, 0.2],
          [-1.55, -0.5, 0.4],
          [0.3, 1.5, -0.6],
          [-0.4, -1.45, -0.5],
        ].map((pos, idx) => (
          <Sphere key={idx} args={[0.09, 16, 16]} position={pos as [number, number, number]}>
            <meshStandardMaterial
              color={idx % 2 === 0 ? '#20BFA9' : '#7357E8'}
              emissive={idx % 2 === 0 ? '#20BFA9' : '#7357E8'}
              emissiveIntensity={0.7}
            />
          </Sphere>
        ))}
      </group>
    </Float>
  )
}

export function SecurityShield3D({ hasThreats = false }: { hasThreats?: boolean }) {
  return (
    <div className="w-full h-64 rounded-2xl bg-gradient-to-br from-[#EDE8FF] via-white to-[#E6FAF7] border border-[#E5E3F3] overflow-hidden relative">
      <Canvas camera={{ position: [0, 0, 4.8], fov: 45 }}>
        <ambientLight intensity={0.8} />
        <pointLight position={[5, 5, 5]} intensity={1.2} color="#ffffff" />
        <pointLight position={[-5, -3, 3]} intensity={0.8} color="#9867F5" />
        <CoreShield hasThreats={hasThreats} />
        <OrbitControls enableZoom={false} enablePan={false} autoRotate autoRotateSpeed={0.8} />
      </Canvas>
      <div className="absolute bottom-3 left-4 right-4 flex items-center justify-between pointer-events-none">
        <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-white/90 text-[#25243A] shadow-sm border border-[#E5E3F3]">
          AI Neural Shield • Interactive 3D
        </span>
        <span
          className={`px-2.5 py-1 rounded-full text-[11px] font-semibold shadow-sm ${
            hasThreats
              ? 'bg-[#FF7777]/15 text-[#D94848] border border-[#FF7777]/30'
              : 'bg-[#20BFA9]/15 text-[#138A7A] border border-[#20BFA9]/30'
          }`}
        >
          {hasThreats ? 'Threats Active' : 'Perimeter Secure'}
        </span>
      </div>
    </div>
  )
}

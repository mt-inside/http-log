package output

// Renderers for the contents of PEM blocks other than certificates and keys.

import (
	"fmt"

	"github.com/mt-inside/http-log/pkg/codec"
)

// minFiniteFieldBits is the smallest DH or DSA prime that's considered strong enough (NIST SP 800-57: 2048 bits for 112-bit security)
const minFiniteFieldBits = 2048

// ECParameters renders the curve an "EC PARAMETERS" block names or describes
func (s TtyStyler) ECParameters(p *codec.ECParameters) string {
	switch {
	case !p.Explicit:
		return fmt.Sprintf("EC parameters %s\n", s.Noun(p.Curve))
	case p.Curve != "":
		return fmt.Sprintf("EC parameters %s (explicit)\n", s.Noun(p.Curve))
	case p.FieldBits != 0:
		return fmt.Sprintf("EC parameters %s (explicit, %s-bit prime field)\n", s.Info("<unknown curve>"), s.Number(p.FieldBits))
	default:
		return fmt.Sprintf("EC parameters %s (explicit, characteristic-two field)\n", s.Info("<unknown curve>"))
	}
}

// DomainParameters renders DH or DSA domain parameters' sizes, warning of primes that are too small
func (s TtyStyler) DomainParameters(p *codec.DomainParameters) string {
	bits := p.P.BitLen()
	prime := s.Number(bits)
	if bits < minFiniteFieldBits {
		prime = s.Warn(bits)
	}
	str := fmt.Sprintf("%s parameters: prime %s bits", s.Noun(p.Algorithm), prime)
	if p.Q != nil {
		str += fmt.Sprintf(", subgroup %s bits", s.Number(p.Q.BitLen()))
	} else {
		str += fmt.Sprintf(", generator %s", s.Number(p.G)) // Small, eg 2; X9.42 and DSA's are as big as the prime, so aren't shown
	}
	return str + "\n"
}

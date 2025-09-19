package fceds.tabs.automorphicSignature;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class AUTPublicSecretKey implements Serializable {
    private AUTSecretKey autSecretKey;//私钥
    private AUTPublicKey autPublicKey;//公钥
}

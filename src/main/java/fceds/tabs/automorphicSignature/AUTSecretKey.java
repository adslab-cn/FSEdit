package fceds.tabs.automorphicSignature;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class AUTSecretKey implements Serializable {
    private transient Element sk;
    byte[] skByte;

    public AUTSecretKey(Element sk) {
        this.sk = sk;
        this.skByte = this.sk.toBytes();
    }

}

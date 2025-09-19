package fceds.FCEDS;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import fceds.tabs.automorphicSignature.AUTSecretKey;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class TDSCMasterSecretKey {
    private Element a1;
    private Element a2;
    private Element b1;
    private Element b2;
    private Element d4;
    private Element gd1;
    private Element gd2;
    private Element gd3;
    private AUTSecretKey sk_aut;
}

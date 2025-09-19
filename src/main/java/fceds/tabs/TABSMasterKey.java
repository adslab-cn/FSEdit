package fceds.tabs;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import fceds.tabs.automorphicSignature.AUTSecretKey;

import it.unisa.dia.gas.jpbc.Element;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class TABSMasterKey {
    private Element s;
    private AUTSecretKey autSecretKey;
}

package fsedit.aeq;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import java.util.Map;

@Getter
@AllArgsConstructor
public class AEQMasterPublicKey {
    AEQPublicKey pk;
    Map<String,Element[]> ssk;
}

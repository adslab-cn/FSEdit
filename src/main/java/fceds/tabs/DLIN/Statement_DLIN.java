package fceds.tabs.DLIN;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.Setter;

@AllArgsConstructor
@Getter
@Setter
public class Statement_DLIN {
    private NewVector a;
    private NewVector b;
    private Matrix gamma;
    private transient Element t;
    byte[] tByte;
}

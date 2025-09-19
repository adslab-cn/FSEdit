package fceds.CPABE;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.util.ArrayList;


@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class FAMEMasterKey {
    private Element g;
    private Element h;
    private ArrayList<Element> g_k;
    private ArrayList<Element> A;
    private ArrayList<Element> B;
}

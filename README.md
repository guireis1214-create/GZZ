# MenuFlow — plataforma integrada multi-perfil

## Tela única de acesso e cadastro
A tela inicial reúne três abas: **Entrar**, **Criar conta cliente** e **Cadastrar restaurante**. O cliente e o restaurante fazem seus cadastros no mesmo aplicativo; o cadastro do restaurante fica pendente até o suporte aprovar. O suporte entra com as credenciais configuradas na Render (não há cadastro público de suporte).

## O que está integrado
- Um backend FastAPI atende os três perfis: `support`, `restaurant` e `client`.
- Cadastro e login com senha armazenada em PBKDF2; sessões Bearer expiram em 7 dias.
- Cliente cria conta, vê restaurantes aprovados, faz pedidos e consulta somente os próprios pedidos.
- Restaurante acessa somente os dados associados ao seu `restaurant_id`: cardápio, pedidos, estoque, funcionários e pagamentos.
- Suporte é o único perfil com endpoints de visão global e administração de contas, restaurantes, pedidos e pagamentos.
- Aprovação/suspensão de restaurantes é exclusiva do suporte.
- Ficha técnica por produto relaciona produto e insumos. Ao criar pedido, o servidor calcula preço e baixa estoque de forma transacional. Pedido cancelado devolve os insumos uma única vez.
- Cada pedido cria um registro de pagamento inicialmente `Pendente`.

## Publicar na Render
1. Extraia o ZIP e envie a pasta `menuflow_render_fix` para o repositório.
2. Configure Root Directory como `menuflow_render_fix` (ou deixe em branco se o conteúdo da pasta estiver na raiz do repositório).
3. Build Command: `pip install -r requirements.txt`
4. Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
5. Em Environment, configure obrigatoriamente:
   - `MENUFLOW_SUPPORT_EMAIL` — e-mail administrativo do suporte.
   - `MENUFLOW_SUPPORT_PASSWORD` — senha forte e exclusiva.
6. Publique e teste `/api/health` e `/docs`.

## Fluxo inicial
1. Cadastre um cliente e um restaurante pela tela inicial.
2. Entre com a conta de suporte configurada nas variáveis da Render.
3. Aprove o restaurante na aba Restaurantes.
4. Entre com a conta do restaurante, cadastre insumos em Estoque e produtos em Cardápio.
5. Ao criar/editar cada produto, configure a ficha técnica: quantidade de cada insumo consumida por uma unidade do produto.
6. O cliente poderá então fazer pedidos. A baixa é realizada no servidor no momento em que o pedido é criado; se não houver estoque suficiente ou ficha técnica, o pedido é recusado.
7. Restaurante ou suporte podem marcar o pagamento como Pago após confirmação externa.

## Segurança e limitações importantes
- Não existe senha padrão embutida. Se `MENUFLOW_SUPPORT_PASSWORD` não for configurada, o servidor gera uma senha aleatória e a imprime uma única vez no log de inicialização. Configure a variável antes de publicar e guarde a senha.
- A interface não substitui autorização: cada endpoint protegido valida token, perfil e escopo no backend.
- O módulo de pagamentos registra e administra estados; **não processa Pix/cartão de verdade**. Para cobrança real, ainda é necessário contratar e integrar um gateway (por exemplo, Mercado Pago ou outro), configurar webhooks assinados e reconciliar estornos.
- A baixa de estoque só pode ser calculada corretamente depois de configurar a ficha técnica de cada produto. Cadastre quantidades por unidade (ex.: 0,150 kg de carne por hambúrguer).
- SQLite é adequado para demonstração/baixo volume. Para uso comercial na Render, configure PostgreSQL e armazenamento persistente/backup; o disco local do serviço gratuito pode ser efêmero.
- Antes de operar com clientes reais, ainda são necessários testes de segurança independentes, rate limiting, recuperação de senha, auditoria, política de privacidade/LGPD, regras fiscais e de entrega, monitoramento e backups.
